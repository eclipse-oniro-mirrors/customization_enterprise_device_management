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
#include <vector>

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "hide_launcher_icon_query.h"
#include "message_parcel.h"
#include "utils.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
class HideLauncherIconQueryTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override
    {
        TEST::Utils::SetEdmInitialEnv();
        query_ = std::make_shared<HideLauncherIconQuery>();
    }
    void TearDown() override
    {
        query_.reset();
        TEST::Utils::ResetTokenTypeAndUid();
        ASSERT_TRUE(TEST::Utils::IsOriginalUTEnv());
    }

protected:
    std::shared_ptr<HideLauncherIconQuery> query_;
};

/**
 * @tc.name: QueryPolicy_UserIdMismatch_ReturnsParameterError
 * @tc.desc: QueryPolicy rejects a user id that differs from the current foreground user.
 * @tc.type: FUNC
 */
HWTEST_F(HideLauncherIconQueryTest, QueryPolicy_UserIdMismatch_ReturnsParameterError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, 999, false),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: QueryPolicy_WithAdmin_ReturnsStoredArray
 * @tc.desc: QueryPolicy with a non-null admin replies the stored hide list through GetArrayStringPolicy.
 * @tc.type: FUNC
 */
HWTEST_F(HideLauncherIconQueryTest, QueryPolicy_WithAdmin_ReturnsStoredArray, TestSize.Level1)
{
    std::vector<std::string> stored = {"com.test.hide.a", "com.test.hide.b"};
    std::string policyData;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->Serialize(stored, policyData));
    MessageParcel data;
    MessageParcel reply;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, DEFAULT_USER_ID, false), ERR_OK);
    EXPECT_EQ(reply.ReadInt32(), ERR_OK);
    std::vector<std::string> result;
    ASSERT_TRUE(reply.ReadStringVector(&result));
    EXPECT_EQ(result, stored);
}

/**
 * @tc.name: QueryPolicy_WithAdminEmptyPolicy_ReturnsEmptyArray
 * @tc.desc: QueryPolicy with a non-null admin and empty policy replies an empty hide list.
 * @tc.type: FUNC
 */
HWTEST_F(HideLauncherIconQueryTest, QueryPolicy_WithAdminEmptyPolicy_ReturnsEmptyArray, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, DEFAULT_USER_ID, false), ERR_OK);
    EXPECT_EQ(reply.ReadInt32(), ERR_OK);
    std::vector<std::string> result;
    ASSERT_TRUE(reply.ReadStringVector(&result));
    EXPECT_TRUE(result.empty());
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
