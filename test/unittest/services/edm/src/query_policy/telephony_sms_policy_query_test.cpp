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

#include "telephony_sms_policy_query.h"

#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_log.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {

const std::string SMS_TYPE_INCOMING = "incoming";
const std::string SMS_TYPE_OUTGOING = "outgoing";

class TelephonySmsPolicyQueryTest : public testing::Test {
protected:
    void SetUp() override
    {
        query_ = std::make_shared<TelephonySmsPolicyQuery>();
    }

    void TearDown() override
    {
        query_ = nullptr;
    }

    std::shared_ptr<TelephonySmsPolicyQuery> query_;
};

/**
 * @tc.name: TestGetPolicyName
 * @tc.desc: Test TelephonySmsPolicyQuery::GetPolicyName returns correct policy name.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, TestGetPolicyName, TestSize.Level1)
{
    EXPECT_EQ(query_->GetPolicyName(), PolicyName::POLICY_TELEPHONY_SMS_POLICY);
}

/**
 * @tc.name: TestGetPermission
 * @tc.desc: Test TelephonySmsPolicyQuery::GetPermission returns correct permission.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, TestGetPermission, TestSize.Level1)
{
    std::string permission = query_->GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
    EXPECT_EQ(permission, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_TELEPHONY);
    std::string permission2 = query_->GetPermission(IPlugin::PermissionType::NORMAL_DEVICE_ADMIN, "test_tag");
    EXPECT_EQ(permission2, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_TELEPHONY);
}

/**
 * @tc.name: TestQueryPolicyInvalidPolicyFlag
 * @tc.desc: Test TelephonySmsPolicyQuery::QueryPolicy rejects invalid policy flag.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, TestQueryPolicyInvalidPolicyFlag, TestSize.Level1)
{
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    MessageParcel data;
    MessageParcel reply;
    data.WriteString(SMS_TYPE_INCOMING);
    data.WriteInt32(2);

    ErrCode ret = query_->QueryPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestQueryPolicyInvalidPolicyFlagNegative
 * @tc.desc: Test TelephonySmsPolicyQuery::QueryPolicy rejects negative policy flag.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyQueryTest, TestQueryPolicyInvalidPolicyFlagNegative, TestSize.Level1)
{
    std::string policyData = R"({"outgoing":{"policyFlag":1,"numberList":["11111111"]}})";
    MessageParcel data;
    MessageParcel reply;
    data.WriteString(SMS_TYPE_OUTGOING);
    data.WriteInt32(-1);

    ErrCode ret = query_->QueryPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS