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
#include "permission_managed_state_query.h"
#include "utils.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
class PermissionManagedStateQueryTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override
    {
        TEST::Utils::SetEdmInitialEnv();
        query_ = std::make_shared<PermissionManagedStateQuery>();
    }
    void TearDown() override
    {
        query_.reset();
        TEST::Utils::ResetTokenTypeAndUid();
        ASSERT_TRUE(TEST::Utils::IsOriginalUTEnv());
    }

protected:
    std::shared_ptr<PermissionManagedStateQuery> query_;
};

/**
 * @tc.name: QueryPolicy_UnknownAccount_ReturnsParameterError
 * @tc.desc: QueryPolicy rejects the request when the access token cannot be resolved for an unknown account.
 * @tc.type: FUNC
 */
HWTEST_F(PermissionManagedStateQueryTest, QueryPolicy_UnknownAccount_ReturnsParameterError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteString("invalid_app_identifier"));
    ASSERT_TRUE(data.WriteInt32(999));
    ASSERT_TRUE(data.WriteInt32(0));
    ASSERT_TRUE(data.WriteString("ohos.permission.INVALID"));
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, 999),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: QueryPolicy_UnknownAppIdentifier_ReturnsParameterError
 * @tc.desc: QueryPolicy rejects the request when the app identifier does not match any installed bundle.
 * @tc.type: FUNC
 */
HWTEST_F(PermissionManagedStateQueryTest, QueryPolicy_UnknownAppIdentifier_ReturnsParameterError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteString("nonexistent_app_identifier"));
    ASSERT_TRUE(data.WriteInt32(DEFAULT_USER_ID));
    ASSERT_TRUE(data.WriteInt32(0));
    ASSERT_TRUE(data.WriteString("ohos.permission.INVALID"));
    std::string policyData;
    EXPECT_EQ(query_->QueryPolicy(policyData, data, reply, DEFAULT_USER_ID),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
