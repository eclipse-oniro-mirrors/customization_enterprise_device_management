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
#include <gmock/gmock.h>

#define private public
#define protected public
#include "allowed_permission_bundle_plugin.h"
#include "policy_manager.h"
#undef private
#undef protected

#include "allowed_permission_bundle_serializer.h"
#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "iplugin_manager.h"
#include "ipolicy_manager.h"
#include "func_code_utils.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {

class AllowedPermissionBundlePluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void)
    {
        Utils::SetEdmInitialEnv();
    }

    static void TearDownTestSuite(void)
    {
        Utils::ResetTokenTypeAndUid();
        ASSERT_TRUE(Utils::IsOriginalUTEnv());
        std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
    }

    void SetUp() override
    {
        plugin_ = std::make_shared<AllowedPermissionBundlePlugin>();
    }

    void TearDown() override
    {
        plugin_ = nullptr;
    }

    std::shared_ptr<AllowedPermissionBundlePlugin> plugin_;
};

HWTEST_F(AllowedPermissionBundlePluginTest, TestReadParametersInvalidPermission_FAIL, TestSize.Level1)
{
    MessageParcel data;
    data.WriteString("");
    data.WriteString("");
    data.WriteString("com.test.app1");
    data.WriteInt32(100);
    data.WriteInt32(0);

    PolicyOperationParams params;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::ALLOWED_PERMISSION_BUNDLE);
    ErrCode ret = plugin_->ReadParameters(data, params, funcCode);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

HWTEST_F(AllowedPermissionBundlePluginTest, TestReadParametersInvalidAppIdentifier_FAIL, TestSize.Level1)
{
    MessageParcel data;
    data.WriteString("");
    data.WriteString("ohos.permission.CAMERA");
    data.WriteString("");
    data.WriteInt32(100);
    data.WriteInt32(0);

    PolicyOperationParams params;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::ALLOWED_PERMISSION_BUNDLE);
    ErrCode ret = plugin_->ReadParameters(data, params, funcCode);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

HWTEST_F(AllowedPermissionBundlePluginTest, TestReadParametersAppUninstallScene_SUC, TestSize.Level1)
{
    MessageParcel data;
    data.WriteString(EdmConstants::SCENE_APP_UNINSTALL);
    data.WriteString("ohos.permission.CAMERA");
    data.WriteString("123456");
    data.WriteString("com.test.app1");
    data.WriteInt32(100);
    data.WriteInt32(0);

    PolicyOperationParams params;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE,
        EdmInterfaceCode::ALLOWED_PERMISSION_BUNDLE);
    ErrCode ret = plugin_->ReadParameters(data, params, funcCode);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(params.scene, PolicyScene::APP_UNINSTALL);
}

HWTEST_F(AllowedPermissionBundlePluginTest, TestReadParametersRemoveScene_SUC, TestSize.Level1)
{
    MessageParcel data;
    data.WriteString("");
    data.WriteString("ohos.permission.CAMERA");
    data.WriteString("123345");
    data.WriteString("com.test.app1");
    data.WriteInt32(100);
    data.WriteInt32(0);

    PolicyOperationParams params;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE,
        EdmInterfaceCode::ALLOWED_PERMISSION_BUNDLE);
    ErrCode ret = plugin_->ReadParameters(data, params, funcCode);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(params.type, FuncOperateType::REMOVE);
    EXPECT_EQ(params.scene, PolicyScene::POLICY_REMOVE);
}

HWTEST_F(AllowedPermissionBundlePluginTest, TestOnGetPolicy_SUC, TestSize.Level1)
{
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = plugin_->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestOnHandlePolicySetTypeAppNotInstalled
 * @tc.desc: Test OnHandlePolicy with SET type fails when app is not installed (GetBundleNameByAppId fails).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestOnHandlePolicySetTypeAppNotInstalled, TestSize.Level1)
{
    MessageParcel data;
    data.WriteString("");
    data.WriteString("ohos.permission.CAMERA");
    data.WriteString("fakeAppId123");
    data.WriteString("com.test.notinstalled");
    data.WriteInt32(DEFAULT_USER_ID);
    data.WriteInt32(0);

    MessageParcel reply;
    HandlePolicyData policyData{"", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::ALLOWED_PERMISSION_BUNDLE);
    ErrCode ret = plugin_->OnHandlePolicy(funcCode, data, reply, policyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::DOCK_APP_NOT_INSTALLED);
}

/**
 * @tc.name: TestOnHandlePolicyRemoveTypePermissionNotDisallowed
 * @tc.desc: Test OnHandlePolicy with REMOVE type fails when permission is not in disallowed list.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestOnHandlePolicyRemoveTypePermissionNotDisallowed, TestSize.Level1)
{
    MessageParcel data;
    data.WriteString("");
    data.WriteString("ohos.permission.CAMERA");
    data.WriteString("fakeAppId123");
    data.WriteString("com.test.app1");
    data.WriteInt32(DEFAULT_USER_ID);
    data.WriteInt32(0);

    MessageParcel reply;
    HandlePolicyData policyData{"", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE,
        EdmInterfaceCode::ALLOWED_PERMISSION_BUNDLE);
    ErrCode ret = plugin_->OnHandlePolicy(funcCode, data, reply, policyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::CANNOT_SET_ALLOWED_PERMISSION_BUNDLE);
}

/**
 * @tc.name: TestCheckPermissionDisallowedNotInList
 * @tc.desc: Test CheckPermissionDisallowed returns CANNOT_SET_ALLOWED_PERMISSION_BUNDLE when permission not in list.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestCheckPermissionDisallowedNotInList, TestSize.Level1)
{
    ErrCode ret = plugin_->CheckPermissionDisallowed("ohos.permission.NOT_IN_LIST", DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::CANNOT_SET_ALLOWED_PERMISSION_BUNDLE);
}

/**
 * @tc.name: TestCheckPermissionDisallowedInList
 * @tc.desc: Test CheckPermissionDisallowed returns ERR_OK when permission is in disallowed list.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestCheckPermissionDisallowedInList, TestSize.Level1)
{
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();
    std::string testPermission = "ohos.permission.TEST_DISALLOWED";
    std::string serialized;
    ArrayStringSerializer::GetInstance()->Serialize(std::vector<std::string>{testPermission}, serialized);
    ErrCode setRet = policyManager->SetPolicy("", PolicyName::POLICY_DISALLOWED_PERMISSION,
        serialized, serialized, DEFAULT_USER_ID);
    ASSERT_TRUE(setRet == ERR_OK);

    ErrCode ret = plugin_->CheckPermissionDisallowed(testPermission, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);

    policyManager->SetPolicy("", PolicyName::POLICY_DISALLOWED_PERMISSION, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnSetPolicyPermissionNotDisallowed
 * @tc.desc: Test OnSetPolicy fails when permission is not in the disallowed list.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestOnSetPolicyPermissionNotDisallowed, TestSize.Level1)
{
    ApplicationInstance appInstance;
    appInstance.appIdentifier = "fakeAppId";
    appInstance.bundleName = "com.test.app";
    appInstance.accountId = DEFAULT_USER_ID;
    appInstance.appIndex = 0;
    std::map<std::string, std::vector<ApplicationInstance>> currentData;
    std::map<std::string, std::vector<ApplicationInstance>> mergeData;
    ErrCode ret = plugin_->OnSetPolicy("ohos.permission.NOT_DISALLOWED", appInstance, currentData, mergeData);
    EXPECT_EQ(ret, EdmReturnErrCode::CANNOT_SET_ALLOWED_PERMISSION_BUNDLE);
}

/**
 * @tc.name: TestOnSetPolicyPermissionDisallowed
 * @tc.desc: Test OnSetPolicy proceeds past CheckPermissionDisallowed when permission is in the disallowed list.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestOnSetPolicyPermissionDisallowed, TestSize.Level1)
{
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();
    std::string testPermission = "ohos.permission.TEST_DISALLOWED_SET";
    std::string serialized;
    ArrayStringSerializer::GetInstance()->Serialize(std::vector<std::string>{testPermission}, serialized);
    ErrCode setRet = policyManager->SetPolicy("", PolicyName::POLICY_DISALLOWED_PERMISSION,
        serialized, serialized, DEFAULT_USER_ID);
    ASSERT_TRUE(setRet == ERR_OK);

    ApplicationInstance appInstance;
    appInstance.appIdentifier = "fakeAppId";
    appInstance.bundleName = "com.test.app";
    appInstance.accountId = DEFAULT_USER_ID;
    appInstance.appIndex = 0;
    std::map<std::string, std::vector<ApplicationInstance>> currentData;
    std::map<std::string, std::vector<ApplicationInstance>> mergeData;
    ErrCode ret = plugin_->OnSetPolicy(testPermission, appInstance, currentData, mergeData);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);

    policyManager->SetPolicy("", PolicyName::POLICY_DISALLOWED_PERMISSION, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnRemovePolicyPermissionNotDisallowed
 * @tc.desc: Test OnRemovePolicy fails when permission is not in the disallowed list.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestOnRemovePolicyPermissionNotDisallowed, TestSize.Level1)
{
    ApplicationInstance appInstance;
    appInstance.appIdentifier = "fakeAppId";
    appInstance.bundleName = "com.test.app";
    appInstance.accountId = DEFAULT_USER_ID;
    appInstance.appIndex = 0;
    std::map<std::string, std::vector<ApplicationInstance>> currentData;
    std::map<std::string, std::vector<ApplicationInstance>> mergeData;
    ErrCode ret = plugin_->OnRemovePolicy("ohos.permission.NOT_DISALLOWED", appInstance,
        currentData, mergeData, PolicyScene::POLICY_REMOVE);
    EXPECT_EQ(ret, EdmReturnErrCode::CANNOT_SET_ALLOWED_PERMISSION_BUNDLE);
}

/**
 * @tc.name: TestOnRemovePolicyAppNotInCurrentData
 * @tc.desc: Test OnRemovePolicy returns ERR_OK when the app is not in current data.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestOnRemovePolicyAppNotInCurrentData, TestSize.Level1)
{
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();
    std::string testPermission = "ohos.permission.TEST_REMOVE";
    std::string serialized;
    ArrayStringSerializer::GetInstance()->Serialize(std::vector<std::string>{testPermission}, serialized);
    ErrCode setRet = policyManager->SetPolicy("", PolicyName::POLICY_DISALLOWED_PERMISSION,
        serialized, serialized, DEFAULT_USER_ID);
    ASSERT_TRUE(setRet == ERR_OK);

    ApplicationInstance appInstance;
    appInstance.appIdentifier = "fakeAppId";
    appInstance.bundleName = "com.test.app";
    appInstance.accountId = DEFAULT_USER_ID;
    appInstance.appIndex = 0;
    std::map<std::string, std::vector<ApplicationInstance>> currentData;
    std::map<std::string, std::vector<ApplicationInstance>> mergeData;
    ErrCode ret = plugin_->OnRemovePolicy(testPermission, appInstance,
        currentData, mergeData, PolicyScene::POLICY_REMOVE);
    EXPECT_EQ(ret, ERR_OK);

    policyManager->SetPolicy("", PolicyName::POLICY_DISALLOWED_PERMISSION, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnAdminRemove
 * @tc.desc: Test OnAdminRemove with empty data returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestOnAdminRemove, TestSize.Level1)
{
    ErrCode ret = plugin_->OnAdminRemove("com.edm.test.admin", "", "", DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestOnAdminRemoveWithData
 * @tc.desc: Test OnAdminRemove with non-empty JSON data returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestOnAdminRemoveWithData, TestSize.Level1)
{
    std::string jsonData = R"({"ohos.permission.CAMERA":[{"appIdentifier":"appId","bundleName":"com.test",)"
        R"("accountId":100,"appIndex":0}]})";
    ErrCode ret = plugin_->OnAdminRemove("com.edm.test.admin", jsonData, jsonData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetOthersMergePolicyDataNoAdmins
 * @tc.desc: Test GetOthersMergePolicyData returns ERR_OK when no admins hold the policy.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestGetOthersMergePolicyDataNoAdmins, TestSize.Level1)
{
    std::string othersMergePolicyData;
    ErrCode ret = plugin_->GetOthersMergePolicyData("com.edm.test.admin", DEFAULT_USER_ID,
        othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestPreparePolicyDataSetType
 * @tc.desc: Test PreparePolicyData with SET type returns ERR_OK and merges data.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestPreparePolicyDataSetType, TestSize.Level1)
{
    std::string policyDataStr = R"({"ohos.permission.CAMERA":[{"appIdentifier":"appId1",)"
        R"("bundleName":"com.app1","accountId":100,"appIndex":0}]})";
    std::string mergePolicyDataStr;
    std::map<std::string, std::vector<ApplicationInstance>> currentData;
    std::map<std::string, std::vector<ApplicationInstance>> mergeData;
    ErrCode ret = plugin_->PreparePolicyData(policyDataStr, mergePolicyDataStr,
        FuncOperateType::SET, currentData, mergeData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(currentData.empty());
}

/**
 * @tc.name: TestPreparePolicyDataRemoveType
 * @tc.desc: Test PreparePolicyData with REMOVE type returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestPreparePolicyDataRemoveType, TestSize.Level1)
{
    std::string policyDataStr = R"({"ohos.permission.CAMERA":[{"appIdentifier":"appId1",)"
        R"("bundleName":"com.app1","accountId":100,"appIndex":0}]})";
    std::string mergePolicyDataStr;
    std::map<std::string, std::vector<ApplicationInstance>> currentData;
    std::map<std::string, std::vector<ApplicationInstance>> mergeData;
    ErrCode ret = plugin_->PreparePolicyData(policyDataStr, mergePolicyDataStr,
        FuncOperateType::REMOVE, currentData, mergeData);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestExecutePolicyOperationInvalidType
 * @tc.desc: Test ExecutePolicyOperation returns PARAMETER_VERIFICATION_FAILED for invalid type.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestExecutePolicyOperationInvalidType, TestSize.Level1)
{
    PolicyOperationParams params;
    params.type = static_cast<FuncOperateType>(999);
    std::map<std::string, std::vector<ApplicationInstance>> currentData;
    std::map<std::string, std::vector<ApplicationInstance>> mergeData;
    ErrCode ret = plugin_->ExecutePolicyOperation(params, currentData, mergeData);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestExecutePolicyOperationSetType
 * @tc.desc: Test ExecutePolicyOperation with SET type calls OnSetPolicy.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestExecutePolicyOperationSetType, TestSize.Level1)
{
    PolicyOperationParams params;
    params.type = FuncOperateType::SET;
    params.permission = "ohos.permission.NOT_DISALLOWED";
    params.appInstance.appIdentifier = "fakeAppId";
    params.appInstance.bundleName = "com.test.app";
    params.appInstance.accountId = DEFAULT_USER_ID;
    params.appInstance.appIndex = 0;
    std::map<std::string, std::vector<ApplicationInstance>> currentData;
    std::map<std::string, std::vector<ApplicationInstance>> mergeData;
    ErrCode ret = plugin_->ExecutePolicyOperation(params, currentData, mergeData);
    EXPECT_EQ(ret, EdmReturnErrCode::CANNOT_SET_ALLOWED_PERMISSION_BUNDLE);
}

/**
 * @tc.name: TestExecutePolicyOperationRemoveType
 * @tc.desc: Test ExecutePolicyOperation with REMOVE type calls OnRemovePolicy.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedPermissionBundlePluginTest, TestExecutePolicyOperationRemoveType, TestSize.Level1)
{
    PolicyOperationParams params;
    params.type = FuncOperateType::REMOVE;
    params.permission = "ohos.permission.NOT_DISALLOWED";
    params.appInstance.appIdentifier = "fakeAppId";
    params.appInstance.bundleName = "com.test.app";
    params.appInstance.accountId = DEFAULT_USER_ID;
    params.appInstance.appIndex = 0;
    std::map<std::string, std::vector<ApplicationInstance>> currentData;
    std::map<std::string, std::vector<ApplicationInstance>> mergeData;
    ErrCode ret = plugin_->ExecutePolicyOperation(params, currentData, mergeData);
    EXPECT_EQ(ret, EdmReturnErrCode::CANNOT_SET_ALLOWED_PERMISSION_BUNDLE);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS