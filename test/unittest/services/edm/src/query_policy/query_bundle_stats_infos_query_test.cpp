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

#include <memory>
#include <string>

#include "edm_constants.h"
#include "edm_errors.h"
#include "message_parcel.h"
#include "query_bundle_stats_infos_query.h"
#include "utils.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
constexpr int64_t BUNDLE_STATS_ONE_HOUR_MS = 3600000;
} // namespace

class QueryBundleStatsInfosQueryTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override
    {
        TEST::Utils::SetEdmInitialEnv();
        query_ = std::make_shared<QueryBundleStatsInfosQuery>();
    }
    void TearDown() override
    {
        query_.reset();
        TEST::Utils::ResetTokenTypeAndUid();
        ASSERT_TRUE(TEST::Utils::IsOriginalUTEnv());
    }

protected:
    std::shared_ptr<QueryBundleStatsInfosQuery> query_;
};

/**
 * @tc.name: QueryPolicy_MissingStartTime_ReturnsSystemAbnormally
 * @tc.desc: QueryPolicy fails when the start time cannot be read from the parcel.
 * @tc.type: FUNC
 */
HWTEST_F(QueryBundleStatsInfosQueryTest, QueryPolicy_MissingStartTime_ReturnsSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, DEFAULT_USER_ID),
        EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: QueryPolicy_MissingEndTime_ReturnsSystemAbnormally
 * @tc.desc: QueryPolicy fails when the end time cannot be read from the parcel.
 * @tc.type: FUNC
 */
HWTEST_F(QueryBundleStatsInfosQueryTest, QueryPolicy_MissingEndTime_ReturnsSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteInt64(0));
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, DEFAULT_USER_ID),
        EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: QueryPolicy_NegativeStartTime_ReturnsParameterError
 * @tc.desc: QueryPolicy rejects a negative start time.
 * @tc.type: FUNC
 */
HWTEST_F(QueryBundleStatsInfosQueryTest, QueryPolicy_NegativeStartTime_ReturnsParameterError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteInt64(-1));
    ASSERT_TRUE(data.WriteInt64(BUNDLE_STATS_ONE_HOUR_MS));
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, DEFAULT_USER_ID),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: QueryPolicy_NegativeEndTime_ReturnsParameterError
 * @tc.desc: QueryPolicy rejects a negative end time.
 * @tc.type: FUNC
 */
HWTEST_F(QueryBundleStatsInfosQueryTest, QueryPolicy_NegativeEndTime_ReturnsParameterError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteInt64(0));
    ASSERT_TRUE(data.WriteInt64(-1));
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, DEFAULT_USER_ID),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: QueryPolicy_StartAfterEnd_ReturnsParameterError
 * @tc.desc: QueryPolicy rejects a time range whose start is later than its end.
 * @tc.type: FUNC
 */
HWTEST_F(QueryBundleStatsInfosQueryTest, QueryPolicy_StartAfterEnd_ReturnsParameterError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteInt64(BUNDLE_STATS_ONE_HOUR_MS));
    ASSERT_TRUE(data.WriteInt64(0));
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, DEFAULT_USER_ID),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: QueryPolicy_IntervalShorterThanOneHour_ReturnsParameterError
 * @tc.desc: QueryPolicy rejects a time range shorter than one hour.
 * @tc.type: FUNC
 */
HWTEST_F(QueryBundleStatsInfosQueryTest, QueryPolicy_IntervalShorterThanOneHour_ReturnsParameterError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteInt64(0));
    ASSERT_TRUE(data.WriteInt64(BUNDLE_STATS_ONE_HOUR_MS - 1));
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, DEFAULT_USER_ID),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
