/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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
#include "password_policy_plugin_test.h"
#include "password_policy_serializer.h"
#include "password_policy_utils.h"
#include "utils.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string TEST_POLICY_DATA = "{\"complexityReg\":\"^(?=.*[a-zA-Z]).{1,9}$\", \"validityPeriod\": 2,"
    "\"additionalDescription\": \"testDescription\"}";
const std::string TEST_POLICY_ERR_DATA = "{\"comple\":\"^(?=.*[a-zA-Z]).{1,9}$\", \"validityPeriod\": 2,"
    "\"additionalDescription\": \"testDescription\"}";
const std::string TEST_VALUE_COMPLEXITYREG = "^(?=.*[a-zA-Z]).{1,9}$";
const std::string TEST_VALUE_ADDITIONAL_DESCRIPTION = "testDescription";
void PasswordPolicyPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void PasswordPolicyPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestOnSetPolicyEmpty
 * @tc.desc: Test PasswordPolicyPlugin::OnSetPolicy
 * @tc.type: FUNC
 */
HWTEST_F(PasswordPolicyPluginTest, TestOnSetPolicy, TestSize.Level1)
{
    PasswordPolicyPlugin plugin;
    PasswordPolicy policy;
    PasswordPolicy currentData;
    PasswordPolicy mergeData;
    ErrCode ret = plugin.OnSetPolicy(policy, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnSetPolicyWithPasswordAlgs
 * @tc.desc: Test PasswordPolicyPlugin::OnSetPolicy with passwordAlgs parameter
 * @tc.type: FUNC
 */
HWTEST_F(PasswordPolicyPluginTest, TestOnSetPolicyWithPasswordAlgs, TestSize.Level1)
{
    PasswordPolicyPlugin plugin;
    PasswordPolicy policy;
    policy.complexityReg = "^(?=.*[a-zA-Z]).{1,9}$";
    policy.validityPeriod = 200000;
    policy.additionalDescription = "testDescription";
    policy.passwordAlgs = static_cast<int32_t>(PasswordAlgs::SCRYPT_HKDF_SM4);
    PasswordPolicy currentData;
    PasswordPolicy mergeData;
    ErrCode ret = plugin.OnSetPolicy(policy, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(mergeData.passwordAlgs == static_cast<int32_t>(PasswordAlgs::SCRYPT_HKDF_SM4));
}

/**
 * @tc.name: TestOnSetPolicyWithDefaultPasswordAlgs
 * @tc.desc: Test PasswordPolicyPlugin::OnSetPolicy with default passwordAlgs value
 * @tc.type: FUNC
 */
HWTEST_F(PasswordPolicyPluginTest, TestOnSetPolicyWithDefaultPasswordAlgs, TestSize.Level1)
{
    PasswordPolicyPlugin plugin;
    PasswordPolicy policy;
    policy.complexityReg = "^(?=.*[a-zA-Z]).{1,9}$";
    policy.validityPeriod = 2;
    policy.additionalDescription = "testDescription";
    policy.passwordAlgs = static_cast<int32_t>(PasswordAlgs::NONE);
    PasswordPolicy currentData;
    PasswordPolicy mergeData;
    ErrCode ret = plugin.OnSetPolicy(policy, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(mergeData.passwordAlgs == static_cast<int32_t>(PasswordAlgs::NONE));
}

/**
 * @tc.name: TestOnSetPolicyWithInvalidRegex
 * @tc.desc: Test OnSetPolicy with invalid complexity regex.
 * @tc.type: FUNC
 */
HWTEST_F(PasswordPolicyPluginTest, TestOnSetPolicyWithInvalidRegex, TestSize.Level1)
{
    PasswordPolicyPlugin plugin;
    PasswordPolicy policy;
    policy.complexityReg = "[";
    policy.passwordAlgs = static_cast<int32_t>(PasswordAlgs::NONE);
    PasswordPolicy currentData;
    PasswordPolicy mergeData;
    ErrCode ret = plugin.OnSetPolicy(policy, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestOnSetPolicyWithInvalidPasswordAlgs
 * @tc.desc: Test OnSetPolicy with invalid passwordAlgs value.
 * @tc.type: FUNC
 */
HWTEST_F(PasswordPolicyPluginTest, TestOnSetPolicyWithInvalidPasswordAlgs, TestSize.Level1)
{
    PasswordPolicyPlugin plugin;
    PasswordPolicy policy;
    policy.complexityReg = "^(?=.*[a-zA-Z]).{1,9}$";
    policy.passwordAlgs = 99;
    PasswordPolicy currentData;
    PasswordPolicy mergeData;
    ErrCode ret = plugin.OnSetPolicy(policy, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnSetPolicyWithScryptHkdfAes
 * @tc.desc: Test OnSetPolicy with SCRYPT_HKDF_AES passwordAlgs.
 * @tc.type: FUNC
 */
HWTEST_F(PasswordPolicyPluginTest, TestOnSetPolicyWithScryptHkdfAes, TestSize.Level1)
{
    PasswordPolicyPlugin plugin;
    PasswordPolicy policy;
    policy.complexityReg = "^(?=.*[a-zA-Z]).{1,9}$";
    policy.passwordAlgs = static_cast<int32_t>(PasswordAlgs::SCRYPT_HKDF_AES);
    PasswordPolicy currentData;
    PasswordPolicy mergeData;
    ErrCode ret = plugin.OnSetPolicy(policy, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnAdminRemove
 * @tc.desc: Test PasswordPolicyPlugin::OnAdminRemove.
 * @tc.type: FUNC
 */
HWTEST_F(PasswordPolicyPluginTest, TestOnAdminRemove, TestSize.Level1)
{
    PasswordPolicyPlugin plugin;
    PasswordPolicy data;
    data.passwordAlgs = static_cast<int32_t>(PasswordAlgs::SCRYPT_HKDF_SM4);
    PasswordPolicy mergeData;
    ErrCode ret = plugin.OnAdminRemove("admin", data, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestOnAdminRemoveWithNoneAlgs
 * @tc.desc: Test OnAdminRemove when data.passwordAlgs is NONE.
 * @tc.type: FUNC
 */
HWTEST_F(PasswordPolicyPluginTest, TestOnAdminRemoveWithNoneAlgs, TestSize.Level1)
{
    PasswordPolicyPlugin plugin;
    PasswordPolicy data;
    data.passwordAlgs = static_cast<int32_t>(PasswordAlgs::NONE);
    PasswordPolicy mergeData;
    ErrCode ret = plugin.OnAdminRemove("admin", data, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS