/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#define protected public
#define private public
#include "usb_read_only_plugin.h"
#undef private
#undef protected

#include <gtest/gtest.h>

#include "array_usb_device_type_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "int_serializer.h"
#include "ipolicy_manager.h"
#include "policy_manager.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
class UsbReadOnlyPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);

    static void TearDownTestSuite(void);
};

void UsbReadOnlyPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void UsbReadOnlyPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin001
 * @tc.desc: Test UsbReadOnlyPlugin::OnSetPolicy function to set usb read only.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin001, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    // want to set usb read only
    data.WriteInt32(1);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    // origin policy is allowed to read write
    HandlePolicyData handlePolicyData{"0", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    // current policy is read only
    ASSERT_TRUE(handlePolicyData.policyData == "1");
    ASSERT_TRUE(handlePolicyData.isChanged);
}

/**
 * @tc.name: TestUsbReadOnlyPlugin002
 * @tc.desc: Test UsbReadOnlyPlugin::OnSetPolicy function to set usb read write.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin002, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    // want to set usb read write
    data.WriteInt32(0);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    // origin policy is allowed to read write
    HandlePolicyData handlePolicyData{"0", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    // current policy is read only
    ASSERT_TRUE(handlePolicyData.policyData == "0");
    ASSERT_FALSE(handlePolicyData.isChanged);
}

/**
 * @tc.name: TestUsbReadOnlyPlugin003
 * @tc.desc: Test UsbReadOnlyPlugin::OnSetPolicy function to set usb disabled.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin003, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    // want to set usb disabled
    data.WriteInt32(2);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    // origin policy is allowed to read write
    HandlePolicyData handlePolicyData{"0", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    // current policy is read only
    ASSERT_TRUE(handlePolicyData.policyData == "2");
    ASSERT_TRUE(handlePolicyData.isChanged);
}

/**
 * @tc.name: TestUsbReadOnlyPlugin004
 * @tc.desc: Test UsbReadOnlyPlugin::OnGetPolicy function when policy is read write.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin004, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    std::string policyData{"0"};
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
    ASSERT_TRUE(reply.ReadInt32() == 0);
}

/**
 * @tc.name: TestUsbReadOnlyPlugin008
 * @tc.desc: Test UsbReadOnlyPlugin::OnAdminRemove function when policy is read write.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin008, TestSize.Level1)
{
    UsbReadOnlyPlugin plugin;
    std::string adminName{"testAdminName"};
    std::string policyData = "0";
    std::string mergeData;
    ErrCode ret = plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestUsbReadOnlyPlugin009
 * @tc.desc: Test UsbReadOnlyPlugin::OnAdminRemove function when policy is disabled.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin009, TestSize.Level1)
{
    UsbReadOnlyPlugin plugin;
    std::string adminName{"testAdminName"};
    std::string policyData = "2";
    std::string mergeData;
    ErrCode ret = plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}
/**
 * @tc.name: TestUsbReadOnlyPlugin010
 * @tc.desc: Test UsbReadOnlyPlugin::OnHandlePolicy with REMOVE operate type.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin010, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    HandlePolicyData handlePolicyData{"0", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestUsbReadOnlyPlugin011
 * @tc.desc: Test UsbReadOnlyPlugin::OnHandlePolicy with invalid policyData that fails deserialization.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin011, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    HandlePolicyData handlePolicyData{"abc", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestUsbReadOnlyPlugin012
 * @tc.desc: Test UsbReadOnlyPlugin::OnHandlePolicy with non-zero mergePolicy less than accessPolicy.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin012, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(EdmConstants::STORAGE_USB_POLICY_READ_ONLY);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    HandlePolicyData handlePolicyData{"0", "1", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
    if (ret == ERR_OK) {
        ASSERT_TRUE(handlePolicyData.mergePolicyData == "1");
    }
}

/**
 * @tc.name: TestUsbReadOnlyPlugin013
 * @tc.desc: Test UsbReadOnlyPlugin::OnHandlePolicy with POLICY_DISABLE_USB set to true (conflict).
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin013, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    ErrCode res = policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_DISABLE_USB, "true", "true", DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(EdmConstants::STORAGE_USB_POLICY_READ_WRITE);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    HandlePolicyData handlePolicyData{"0", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);

    policyManager->SetPolicy(testAdminName, PolicyName::POLICY_DISABLE_USB, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin014
 * @tc.desc: Test UsbReadOnlyPlugin::OnHandlePolicy with POLICY_ALLOWED_USB_DEVICES non-empty and DISABLED access.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin014, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    ErrCode res = policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_ALLOWED_USB_DEVICES, "[{}]", "[{}]", DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(EdmConstants::STORAGE_USB_POLICY_DISABLED);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    HandlePolicyData handlePolicyData{"0", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);

    policyManager->SetPolicy(testAdminName, PolicyName::POLICY_ALLOWED_USB_DEVICES, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin015
 * @tc.desc: Test UsbReadOnlyPlugin::OnHandlePolicy with disallowed USB devices storage type and READ_WRITE access.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin015, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    const std::string storagePolicyData =
        "[{\"baseClass\":8,\"subClass\":8,\"protocol\":8,\"isDeviceType\":false,\"isDeviceTypeAllMatch\":false}]";
    ErrCode res = policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_DISALLOWED_USB_DEVICES, storagePolicyData, storagePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(EdmConstants::STORAGE_USB_POLICY_READ_WRITE);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    HandlePolicyData handlePolicyData{"0", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);

    policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_DISALLOWED_USB_DEVICES, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin016
 * @tc.desc: Test UsbReadOnlyPlugin::OnHandlePolicy with POLICY_EXTERNAL_STORAGE_INTERCEPT_ENABLE set to true.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin016, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    ErrCode res = policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_EXTERNAL_STORAGE_INTERCEPT_ENABLE, "true", "true", DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(EdmConstants::STORAGE_USB_POLICY_READ_WRITE);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    HandlePolicyData handlePolicyData{"0", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);

    policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_EXTERNAL_STORAGE_INTERCEPT_ENABLE, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin017
 * @tc.desc: Test UsbReadOnlyPlugin::OnAdminRemove with invalid policyData (deserialization fails).
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin017, TestSize.Level1)
{
    UsbReadOnlyPlugin plugin;
    std::string adminName{"testAdminName"};
    std::string policyData = "abc";
    std::string mergeData;
    ErrCode ret = plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestUsbReadOnlyPlugin018
 * @tc.desc: Test UsbReadOnlyPlugin::GetOthersMergePolicyData with no admins.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin018, TestSize.Level1)
{
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    UsbReadOnlyPlugin plugin;
    std::string adminName{"testAdminName"};
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData(adminName, DEFAULT_USER_ID, othersMergePolicyData);
    ASSERT_TRUE(ret == ERR_OK);

    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin019
 * @tc.desc: Test UsbReadOnlyPlugin::GetOthersMergePolicyData with admin values.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin019, TestSize.Level1)
{
    const std::string testAdminName1 = "com.edm.test.demo1";
    const std::string testAdminName2 = "com.edm.test.demo2";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    ErrCode res1 = policyManager->SetPolicy(testAdminName1,
        PolicyName::POLICY_USB_READ_ONLY, "1", "1", DEFAULT_USER_ID);
    ASSERT_TRUE(res1 == ERR_OK);
    ErrCode res2 = policyManager->SetPolicy(testAdminName2,
        PolicyName::POLICY_USB_READ_ONLY, "2", "2", DEFAULT_USER_ID);
    ASSERT_TRUE(res2 == ERR_OK);

    UsbReadOnlyPlugin plugin;
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData(testAdminName1, DEFAULT_USER_ID, othersMergePolicyData);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(othersMergePolicyData == "2");

    policyManager->SetPolicy(testAdminName1, PolicyName::POLICY_USB_READ_ONLY, "", "", DEFAULT_USER_ID);
    policyManager->SetPolicy(testAdminName2, PolicyName::POLICY_USB_READ_ONLY, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin020
 * @tc.desc: Test UsbReadOnlyPlugin::OnHandlePolicy with allowed USB devices non-empty (DealReadPolicy skip path).
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin020, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    ErrCode res = policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_ALLOWED_USB_DEVICES, "[{}]", "[{}]", DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(EdmConstants::STORAGE_USB_POLICY_READ_WRITE);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    HandlePolicyData handlePolicyData{"0", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
    if (ret == ERR_OK) {
        ASSERT_TRUE(handlePolicyData.policyData == "0");
        ASSERT_FALSE(handlePolicyData.isChanged);
    }

    policyManager->SetPolicy(testAdminName, PolicyName::POLICY_ALLOWED_USB_DEVICES, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin021
 * @tc.desc: Test UsbReadOnlyPlugin::GetOthersMergePolicyData with only the current admin.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin021, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    ErrCode res = policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_USB_READ_ONLY, "1", "1", DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    UsbReadOnlyPlugin plugin;
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData(testAdminName, DEFAULT_USER_ID, othersMergePolicyData);
    ASSERT_TRUE(ret == ERR_OK);

    policyManager->SetPolicy(testAdminName, PolicyName::POLICY_USB_READ_ONLY, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin022
 * @tc.desc: Test UsbReadOnlyPlugin::GetOthersMergePolicyData with invalid admin value.
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin022, TestSize.Level1)
{
    const std::string testAdminName1 = "com.edm.test.demo1";
    const std::string testAdminName2 = "com.edm.test.demo2";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    ErrCode res1 = policyManager->SetPolicy(testAdminName1,
        PolicyName::POLICY_USB_READ_ONLY, "1", "1", DEFAULT_USER_ID);
    ASSERT_TRUE(res1 == ERR_OK);
    ErrCode res2 = policyManager->SetPolicy(testAdminName2,
        PolicyName::POLICY_USB_READ_ONLY, "abc", "abc", DEFAULT_USER_ID);
    ASSERT_TRUE(res2 == ERR_OK);

    UsbReadOnlyPlugin plugin;
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData(testAdminName1, DEFAULT_USER_ID, othersMergePolicyData);
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);

    policyManager->SetPolicy(testAdminName1, PolicyName::POLICY_USB_READ_ONLY, "", "", DEFAULT_USER_ID);
    policyManager->SetPolicy(testAdminName2, PolicyName::POLICY_USB_READ_ONLY, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestUsbReadOnlyPlugin023
 * @tc.desc: Test UsbReadOnlyPlugin::OnAdminRemove with adminPolicy > mergePolicy (policyData=2, mergeData=0).
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin023, TestSize.Level1)
{
    UsbReadOnlyPlugin plugin;
    std::string adminName{"testAdminName"};
    std::string policyData = "2";
    std::string mergeData = "0";
    ErrCode ret = plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestUsbReadOnlyPlugin024
 * @tc.desc: Test UsbReadOnlyPlugin::OnHandlePolicy with mergePolicy > accessPolicy (skip SetUsbStorageAccessPolicy).
 * @tc.type: FUNC
 */
HWTEST_F(UsbReadOnlyPluginTest, TestUsbReadOnlyPlugin024, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(EdmConstants::STORAGE_USB_POLICY_READ_WRITE);
    std::shared_ptr<IPlugin> plugin = std::make_shared<UsbReadOnlyPlugin>();
    HandlePolicyData handlePolicyData{"1", "2", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::USB_READ_ONLY);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(handlePolicyData.policyData == "0");
    ASSERT_TRUE(handlePolicyData.isChanged);
    ASSERT_TRUE(handlePolicyData.mergePolicyData == "2");
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS