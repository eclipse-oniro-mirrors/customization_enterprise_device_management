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

#define private public
#include "allowed_usb_devices_plugin.h"
#undef private

#include <gtest/gtest.h>
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "ipolicy_manager.h"
#include "policy_manager.h"
#include "plugin_singleton.h"
#include "system_ability_definition.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const int32_t DEVICE_VID_1 = 222;
const int32_t DEVICE_PID_1 = 333;
const int32_t DEVICE_VID_2 = 444;
const int32_t DEVICE_PID_2 = 555;

class AllowedUsbDevicesPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);

    static void TearDownTestSuite(void);
};

void AllowedUsbDevicesPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void AllowedUsbDevicesPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is original ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestOnSetPolicyEmpty
 * @tc.desc: Test AllowUsbDevicesPlugin::OnSetPolicy function when policy is empty.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnSetPolicyEmpty, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData;
    std::vector<UsbDeviceId> currentData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnSetPolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnSetPolicyWithDataAndCurrentData
 * @tc.desc: Test AllowUsbDevicesPlugin::OnSetPolicy function when policy has value and current data is empty.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnSetPolicyWithDataAndCurrentData, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id1;
    id1.SetVendorId(DEVICE_VID_1);
    id1.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id1);
    std::vector<UsbDeviceId> currentData;
    UsbDeviceId id2;
    id2.SetVendorId(DEVICE_VID_2);
    id2.SetProductId(DEVICE_PID_2);
    policyData.emplace_back(id2);
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnSetPolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnSetPolicyWithDataWithoutCurrentData
 * @tc.desc: Test AllowUsbDevicesPlugin::OnSetPolicy function when policy has value and current data.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnSetPolicyWithDataWithoutCurrentData, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id;
    id.SetVendorId(DEVICE_VID_1);
    id.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id);
    std::vector<UsbDeviceId> currentData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnSetPolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnAdminRemovePolicyEmpty
 * @tc.desc: Test AllowUsbDevicesPlugin::OnAdminRemove function when policy is true.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnAdminRemovePolicyEmpty, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::string adminName{"testAdminName"};
    std::vector<UsbDeviceId> policyData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnAdminRemoveFalse
 * @tc.desc: Test AllowUsbDevicesPlugin::OnAdminRemove function when policy is disabled.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnAdminRemoveHasPolicy, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::string adminName{"testAdminName"};
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id;
    id.SetVendorId(DEVICE_VID_1);
    id.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id);
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: HasConflictPolicy_DisallowPermissiveUsbDevicePolicyNotEmpty_ReturnTrue
 * @tc.desc: Test AllowUsbDevicesPlugin::HasConflictPolicy when disallowed permissive USB device policy is not empty.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, HasConflictPolicy_DisallowPermissiveUsbDevicePolicyNotEmpty_ReturnTrue,
    TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    const std::string policyValue = "[{\"baseClass\":8,\"subClass\":6,\"protocol\":50}]";

    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();

    ErrCode res = policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_DISALLOWED_PERMISSIVE_USB_DEVICES, policyValue, policyValue, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    AllowUsbDevicesPlugin plugin;
    bool hasConflict = plugin.HasConflictPolicy();
    ASSERT_TRUE(hasConflict);

    ErrCode clearRes = policyManager->SetPolicy(testAdminName,
        PolicyName::POLICY_DISALLOWED_PERMISSIVE_USB_DEVICES, "", "", DEFAULT_USER_ID);
    ASSERT_TRUE(clearRes == ERR_OK);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnSetPolicyOverLimit
 * @tc.desc: Test OnSetPolicy when data exceeds max size.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnSetPolicyOverLimit, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData(EdmConstants::ALLOWED_USB_DEVICES_MAX_SIZE + 1);
    std::vector<UsbDeviceId> currentData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnSetPolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestOnSetPolicyConflictDisableUsb
 * @tc.desc: Test OnSetPolicy when USB is disabled (conflict).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnSetPolicyConflictDisableUsb, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();
    ErrCode res = policyManager->SetPolicy(testAdminName, PolicyName::POLICY_DISABLE_USB, "true", "true",
        DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id;
    id.SetVendorId(DEVICE_VID_1);
    id.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id);
    std::vector<UsbDeviceId> currentData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnSetPolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);

    policyManager->SetPolicy(testAdminName, PolicyName::POLICY_DISABLE_USB, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnSetPolicyConflictDisallowedUsbDevices
 * @tc.desc: Test OnSetPolicy when disallowed USB devices policy is set (conflict).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnSetPolicyConflictDisallowedUsbDevices, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    const std::string policyValue = "[{\"baseClass\":8,\"subClass\":6,\"protocol\":50}]";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();
    ErrCode res = policyManager->SetPolicy(testAdminName, PolicyName::POLICY_DISALLOWED_USB_DEVICES, policyValue,
        policyValue, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id;
    id.SetVendorId(DEVICE_VID_1);
    id.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id);
    std::vector<UsbDeviceId> currentData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnSetPolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);

    policyManager->SetPolicy(testAdminName, PolicyName::POLICY_DISALLOWED_USB_DEVICES, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnSetPolicyConflictUsbReadOnly
 * @tc.desc: Test OnSetPolicy when USB read-only policy is disabled (conflict).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnSetPolicyConflictUsbReadOnly, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();
    std::string disabledValue = std::to_string(EdmConstants::STORAGE_USB_POLICY_DISABLED);
    ErrCode res = policyManager->SetPolicy(testAdminName, PolicyName::POLICY_USB_READ_ONLY, disabledValue,
        disabledValue, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id;
    id.SetVendorId(DEVICE_VID_1);
    id.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id);
    std::vector<UsbDeviceId> currentData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnSetPolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);

    policyManager->SetPolicy(testAdminName, PolicyName::POLICY_USB_READ_ONLY, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnSetPolicyConflictDisallowUsbSerial
 * @tc.desc: Test OnSetPolicy when USB serial is disabled (conflict).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnSetPolicyConflictDisallowUsbSerial, TestSize.Level1)
{
    const std::string testAdminName = "com.edm.test.demo";
    std::shared_ptr<PolicyManager> policyManager = std::make_shared<PolicyManager>();
    IPolicyManager::policyManagerInstance_ = policyManager.get();
    ErrCode res = policyManager->SetPolicy(testAdminName, PolicyName::POLICY_DISALLOW_USB_SERIAL, "true", "true",
        DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);

    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id;
    id.SetVendorId(DEVICE_VID_1);
    id.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id);
    std::vector<UsbDeviceId> currentData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnSetPolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);

    policyManager->SetPolicy(testAdminName, PolicyName::POLICY_DISALLOW_USB_SERIAL, "", "", DEFAULT_USER_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnRemovePolicyEmpty
 * @tc.desc: Test OnRemovePolicy when data is empty.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnRemovePolicyEmpty, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData;
    std::vector<UsbDeviceId> currentData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnRemovePolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnRemovePolicyOverLimit
 * @tc.desc: Test OnRemovePolicy when data exceeds max size.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnRemovePolicyOverLimit, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData(EdmConstants::ALLOWED_USB_DEVICES_MAX_SIZE + 1);
    std::vector<UsbDeviceId> currentData;
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnRemovePolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestOnRemovePolicyWithData
 * @tc.desc: Test OnRemovePolicy with valid data.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnRemovePolicyWithData, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id;
    id.SetVendorId(DEVICE_VID_1);
    id.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id);
    std::vector<UsbDeviceId> currentData;
    currentData.emplace_back(id);
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnRemovePolicy(policyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestOnAdminRemoveWithDataAndMergeData
 * @tc.desc: Test OnAdminRemove with non-empty data and mergeData.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnAdminRemoveWithDataAndMergeData, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::string adminName{"testAdminName"};
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id;
    id.SetVendorId(DEVICE_VID_1);
    id.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id);
    std::vector<UsbDeviceId> mergeData;
    mergeData.emplace_back(id);
    ErrCode ret = plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnAdminRemoveWithDataEmptyMergeData
 * @tc.desc: Test OnAdminRemove with non-empty data and empty mergeData (SetUsbDisabled path).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedUsbDevicesPluginTest, TestOnAdminRemoveWithDataEmptyMergeData, TestSize.Level1)
{
    AllowUsbDevicesPlugin plugin;
    std::string adminName{"testAdminName"};
    std::vector<UsbDeviceId> policyData;
    UsbDeviceId id;
    id.SetVendorId(DEVICE_VID_1);
    id.SetProductId(DEVICE_PID_1);
    policyData.emplace_back(id);
    std::vector<UsbDeviceId> mergeData;
    ErrCode ret = plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);
    plugin.OnOtherServiceStart(USB_SYSTEM_ABILITY_ID);
    ASSERT_TRUE(ret == ERR_OK);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS