/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>

#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "ashmem.h"
#include "edm_errors.h"
#include "message_parcel.h"
#include "policy_flag.h"
#include "telephony_sms_policy_query.h"
#include "utils.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
constexpr const char* SMS_TEST_TYPE = "blockedSms";
constexpr int32_t SMS_TEST_USER_ID = 100;
constexpr int32_t SMS_INVALID_FLAG = 999;

// JSON shape mirrors TelephonySmsPolicySerializer::Serialize: {"<type>":{"policyFlag":N,"numberList":[...]}}
std::string BuildSmsPolicyData(const std::string &type, int32_t flag, const std::vector<std::string> &numbers)
{
    std::string json = "{\"" + type + "\":{\"policyFlag\":" + std::to_string(flag) + ",\"numberList\":[";
    for (size_t i = 0; i < numbers.size(); ++i) {
        if (i > 0) {
            json += ",";
        }
        json += "\"" + numbers[i] + "\"";
    }
    json += "]}}";
    return json;
}

void WriteSmsQueryData(MessageParcel &data, const std::string &type, int32_t flag)
{
    EXPECT_TRUE(data.WriteString(type));
    EXPECT_TRUE(data.WriteInt32(flag));
}

void ExpectNumberListReply(MessageParcel &reply, const std::vector<std::string> &expected)
{
    EXPECT_EQ(reply.ReadInt32(), ERR_OK);
    int32_t dataSize = reply.ReadInt32();
    sptr<Ashmem> ashmem = reply.ReadAshmem();
    ASSERT_NE(ashmem, nullptr);
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    const void *raw = reinterpret_cast<const void *>(ashmem->ReadFromAshmem(static_cast<uint32_t>(dataSize), 0));
    ASSERT_NE(raw, nullptr);
    MessageParcel expectedParcel;
    ASSERT_TRUE(expectedParcel.WriteStringVector(expected));
    EXPECT_EQ(dataSize, static_cast<int32_t>(expectedParcel.GetDataSize()));
    const void *expectedRaw = reinterpret_cast<const void *>(expectedParcel.GetData());
    EXPECT_EQ(std::memcmp(raw, expectedRaw, expectedParcel.GetDataSize()), 0);
}
} // namespace

class TelephonySmsPolicyQueryTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override
    {
        TEST::Utils::SetEdmInitialEnv();
        query_ = std::make_shared<TelephonySmsPolicyQuery>();
    }
    void TearDown() override
    {
        query_.reset();
        TEST::Utils::ResetTokenTypeAndUid();
        ASSERT_TRUE(TEST::Utils::IsOriginalUTEnv());
    }

protected:
    std::shared_ptr<TelephonySmsPolicyQuery> query_;
};

/**
 * @tc.name: QueryPolicy_InvalidFlag_ReturnsParameterError
 * @tc.desc: QueryPolicy rejects a flag that is neither BLOCK_LIST nor TRUST_LIST.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, QueryPolicy_InvalidFlag_ReturnsParameterError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    WriteSmsQueryData(data, SMS_TEST_TYPE, SMS_INVALID_FLAG);
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, SMS_TEST_USER_ID),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: QueryPolicy_DeserializeFails_ReturnsExecuteTimeout
 * @tc.desc: QueryPolicy maps a malformed policy payload to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, QueryPolicy_DeserializeFails_ReturnsExecuteTimeout, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    WriteSmsQueryData(data, SMS_TEST_TYPE, static_cast<int32_t>(PolicyFlag::BLOCK_LIST));
    std::string policyData = "this is not a json payload";
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, SMS_TEST_USER_ID),
        EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: QueryPolicy_EmptyPolicy_ReturnsEmptyList
 * @tc.desc: QueryPolicy accepts an empty policy and replies with an empty number list via ashmem.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, QueryPolicy_EmptyPolicy_ReturnsEmptyList, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    WriteSmsQueryData(data, SMS_TEST_TYPE, static_cast<int32_t>(PolicyFlag::BLOCK_LIST));
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, SMS_TEST_USER_ID), ERR_OK);
    ExpectNumberListReply(reply, {});
}

/**
 * @tc.name: QueryPolicy_MatchingTypeAndFlag_ReturnsNumberList
 * @tc.desc: QueryPolicy returns the stored number list when type and flag both match.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, QueryPolicy_MatchingTypeAndFlag_ReturnsNumberList, TestSize.Level1)
{
    std::vector<std::string> numbers = {"10086", "10010"};
    std::string policyData = BuildSmsPolicyData(SMS_TEST_TYPE, static_cast<int32_t>(PolicyFlag::BLOCK_LIST), numbers);
    MessageParcel data;
    MessageParcel reply;
    WriteSmsQueryData(data, SMS_TEST_TYPE, static_cast<int32_t>(PolicyFlag::BLOCK_LIST));
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, SMS_TEST_USER_ID), ERR_OK);
    ExpectNumberListReply(reply, numbers);
}

/**
 * @tc.name: QueryPolicy_MismatchedType_ReturnsEmptyList
 * @tc.desc: QueryPolicy replies an empty list when the requested type is not stored.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, QueryPolicy_MismatchedType_ReturnsEmptyList, TestSize.Level1)
{
    std::string policyData = BuildSmsPolicyData(SMS_TEST_TYPE, static_cast<int32_t>(PolicyFlag::BLOCK_LIST),
        {"10086"});
    MessageParcel data;
    MessageParcel reply;
    WriteSmsQueryData(data, "otherSmsType", static_cast<int32_t>(PolicyFlag::BLOCK_LIST));
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, SMS_TEST_USER_ID), ERR_OK);
    ExpectNumberListReply(reply, {});
}

/**
 * @tc.name: QueryPolicy_MismatchedFlag_ReturnsEmptyList
 * @tc.desc: QueryPolicy replies an empty list when the stored flag differs from the requested flag.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, QueryPolicy_MismatchedFlag_ReturnsEmptyList, TestSize.Level1)
{
    std::string policyData = BuildSmsPolicyData(SMS_TEST_TYPE, static_cast<int32_t>(PolicyFlag::BLOCK_LIST),
        {"10086"});
    MessageParcel data;
    MessageParcel reply;
    WriteSmsQueryData(data, SMS_TEST_TYPE, static_cast<int32_t>(PolicyFlag::TRUST_LIST));
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, SMS_TEST_USER_ID), ERR_OK);
    ExpectNumberListReply(reply, {});
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
