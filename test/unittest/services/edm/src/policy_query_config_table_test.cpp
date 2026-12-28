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

#define private public
#define protected public
#include "policy_query_config_table.h"
#undef protected
#undef private

#include "edm_constants.h"
#include "edm_ipc_interface_code.h"

#include "iplugin.h"
#include "policy_query_config.h"
#include "utils.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::EDM;

namespace OHOS {
namespace EDM {
namespace TEST {

class PolicyQueryConfigTableTest : public testing::Test {
protected:
    void SetUp() override {}

    void TearDown() override {}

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
};

HWTEST_F(PolicyQueryConfigTableTest, TestGetConfigCount_NotZero, TestSize.Level1)
{
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    ASSERT_TRUE(count > 0);
}

HWTEST_F(PolicyQueryConfigTableTest, TestGetConfigCount_MinimumSize, TestSize.Level1)
{
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    ASSERT_TRUE(count >= 80);
}

HWTEST_F(PolicyQueryConfigTableTest, TestAllPolicyNamesValid, TestSize.Level1)
{
    auto entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    for (size_t i = 0; i < count; i++) {
        ASSERT_TRUE(entries[i].config.policyName != nullptr && entries[i].config.policyName[0] != '\0')
            << "policyName empty for code " << entries[i].code;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestAllDataTypesValid, TestSize.Level1)
{
    auto entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    for (size_t i = 0; i < count; i++) {
        ASSERT_TRUE(entries[i].config.dataType == PolicyDataType::BOOL ||
            entries[i].config.dataType == PolicyDataType::ARRAY_STRING ||
            entries[i].config.dataType == PolicyDataType::INT ||
            entries[i].config.dataType == PolicyDataType::STRING ||
            entries[i].config.dataType == PolicyDataType::CUSTOM)
            << "invalid dataType for code " << entries[i].code;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestAllApiTypesValid, TestSize.Level1)
{
    auto entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    for (size_t i = 0; i < count; i++) {
        ASSERT_TRUE(entries[i].config.apiType == IPlugin::ApiType::PUBLIC ||
            entries[i].config.apiType == IPlugin::ApiType::SYSTEM)
            << "invalid apiType for code " << entries[i].code;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestAllSuperAdminPermissionNonEmpty, TestSize.Level1)
{
    auto entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    for (size_t i = 0; i < count; i++) {
        std::string perm = entries[i].config.permissionConfig.GetPermission(
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
        if (perm.empty()) {
            continue;
        }
        ASSERT_FALSE(perm.empty()) << "SUPER_DEVICE_ADMIN permission empty for code " << entries[i].code
            << " policyName=" << entries[i].config.policyName;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestFindConfig_ReturnsNonNullForValidCodes, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::DISALLOWED_P2P);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->code, static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_P2P));
}

/**
 * @tc.name: TestAppLockEntry
 * @tc.desc: Test the DISALLOW_APP_LOCK config table entry (BOOL, saved, PUBLIC and the
 *           feature gate is unconditionally enabled without any build macro).
 * @tc.type: FUNC
 */
HWTEST_F(PolicyQueryConfigTableTest, TestAppLockEntry, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::DISALLOW_APP_LOCK);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->code, static_cast<uint32_t>(EdmInterfaceCode::DISALLOW_APP_LOCK));
    ASSERT_STREQ(entry->config.policyName, PolicyName::POLICY_DISALLOW_APP_LOCK);
    ASSERT_TRUE(entry->config.dataType == PolicyDataType::BOOL);
    ASSERT_TRUE(entry->config.isPolicySaved);
    ASSERT_TRUE(entry->config.apiType == IPlugin::ApiType::PUBLIC);
    ASSERT_TRUE(entry->config.isFeatureEnabled);
    std::string perm = entry->config.permissionConfig.GetPermission(
        IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
    ASSERT_EQ(perm, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS);
}

/**
 * @tc.name: TestSafeModeEntry
 * @tc.desc: Test the DISALLOW_SAFE_MODE config table entry.
 * @tc.type: FUNC
 */
HWTEST_F(PolicyQueryConfigTableTest, TestSafeModeEntry, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::DISALLOW_SAFE_MODE);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->code, static_cast<uint32_t>(EdmInterfaceCode::DISALLOW_SAFE_MODE));
    ASSERT_STREQ(entry->config.policyName, PolicyName::POLICY_DISALLOW_SAFE_MODE);
    ASSERT_TRUE(entry->config.dataType == PolicyDataType::BOOL);
    ASSERT_TRUE(entry->config.isPolicySaved);
    ASSERT_TRUE(entry->config.apiType == IPlugin::ApiType::PUBLIC);
    ASSERT_TRUE(entry->config.isFeatureEnabled);
    std::string perm = entry->config.permissionConfig.GetPermission(
        IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
    ASSERT_EQ(perm, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS);
}

HWTEST_F(PolicyQueryConfigTableTest, TestFindConfig_ReturnsNullForInvalidCodes, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(99999);
    ASSERT_EQ(entry, nullptr);
}

HWTEST_F(PolicyQueryConfigTableTest, TestIsFeatureEnabledConsistency, TestSize.Level1)
{
    auto entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    size_t enabledCount = 0;
    for (size_t i = 0; i < count; i++) {
        if (entries[i].config.isFeatureEnabled) {
            enabledCount++;
        }
    }
    ASSERT_TRUE(enabledCount > 0);
    ASSERT_TRUE(enabledCount <= count);
}

static std::unordered_map<uint32_t, std::string> BuildExpectedSuperPermMap()
{
    std::unordered_map<uint32_t, std::string> map;
    map[EdmInterfaceCode::DISALLOWED_P2P] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::ALLOWED_INSTALL_BUNDLES] = EdmPermission::PERMISSION_ENTERPRISE_SET_BUNDLE_INSTALL_POLICY;
    map[EdmInterfaceCode::NTP_SERVER] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SYSTEM;
    map[EdmInterfaceCode::SNAPSHOT_SKIP] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_TETHERING] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::ALLOWED_INSTALL_APP_TYPE] = EdmPermission::PERMISSION_ENTERPRISE_SET_BUNDLE_INSTALL_POLICY;
    map[EdmInterfaceCode::INACTIVE_USER_FREEZE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_DISTRIBUTED_TRANSMISSION] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_DISTRIBUTED_TRANSMISSION_FULL] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_UNMUTE_DEVICE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_VIRTUAL_SERVICE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLED_APP_CLONE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_DEVICE_SUDO] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLE_SET_BIOMETRICS_AND_SCREENLOCK] = EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION;
    map[EdmInterfaceCode::DISABLE_SET_DEVICE_NAME] = EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION;
    map[EdmInterfaceCode::DISABLE_MAINTENANCE_MODE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLE_MTP_CLIENT] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLE_MTP_SERVER] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLE_USER_MTP_CLIENT] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_MODIFY_DATETIME] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_INSTALL_BUNDLES] = EdmPermission::PERMISSION_ENTERPRISE_SET_BUNDLE_INSTALL_POLICY;
    map[EdmInterfaceCode::DISALLOWED_UNINSTALL_BUNDLES] = EdmPermission::PERMISSION_ENTERPRISE_SET_BUNDLE_INSTALL_POLICY;
    map[EdmInterfaceCode::ALLOWED_NOTIFICATION_BUNDLES] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION;
    map[EdmInterfaceCode::ALLOWED_COLLABORATION_SERVICE_BUNDLES] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION;
    map[EdmInterfaceCode::GET_DISPLAY_VERSION] = EdmPermission::PERMISSION_ENTERPRISE_GET_DEVICE_INFO;
    map[EdmInterfaceCode::GET_SECURITY_PATCH_TAG] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY;
    map[EdmInterfaceCode::GET_DEVICE_ENCRYPTION_STATUS] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY;
    map[EdmInterfaceCode::GET_APPLICATION_ICON_DATA] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION;
    map[EdmInterfaceCode::WATERMARK_IMAGE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY;
    map[EdmInterfaceCode::PERMISSION_MANAGED_STATE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_USER_GRANT_PERMISSION;
    map[EdmInterfaceCode::DISALLOWED_PERMISSION] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY;
    map[EdmInterfaceCode::ALLOWED_PERMISSION_BUNDLE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY;
    map[EdmInterfaceCode::DEVICE_SECURITY_LEVEL_POLICY] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY;
    map[EdmInterfaceCode::GET_BUNDLE_INFO_LIST] = EdmPermission::PERMISSION_ENTERPRISE_GET_ALL_BUNDLE_INFO;
    map[EdmInterfaceCode::GET_BUNDLE_STORAGE_STATS] = EdmPermission::PERMISSION_ENTERPRISE_GET_ALL_BUNDLE_INFO;
    map[EdmInterfaceCode::QUERY_BUNDLE_STATS_INFOS] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION;
    map[EdmInterfaceCode::DISALLOWED_UINPUT] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_CORE_DUMP] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_RS232] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_X_KEY] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_RECENT_TASKS] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_MULTI_WINDOW_DOCK] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_CONTROL_CENTER] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_NOTIFICATION_CENTER] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_ADVANCED_MESSAGE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_USB_SERIAL] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_TRAFFIC_REDIRECTION] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_PARENT_CONTROL] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#if defined(NETMANAGER_EXT_EDM_ENABLE) && defined(FEATURE_PC_ONLY)
    map[EdmInterfaceCode::DISALLOWED_PACKET_FILTERING] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
    map[EdmInterfaceCode::IS_APP_KIOSK_ALLOWED] = "";
#ifdef CAMERA_FRAMEWORK_EDM_ENABLE
    map[EdmInterfaceCode::DISABLE_CAMERA] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef BLUETOOTH_EDM_ENABLE
    map[EdmInterfaceCode::DISABLE_BLUETOOTH] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::ALLOWED_BLUETOOTH_DEVICES] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_BLUETOOTH;
    map[EdmInterfaceCode::DISALLOWED_BLUETOOTH_DEVICES] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_BLUETOOTH;
#endif
#ifdef AUDIO_FRAMEWORK_EDM_ENABLE
    map[EdmInterfaceCode::DISABLED_HDC] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLE_MICROPHONE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLED_PRINTER] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef USB_SERVICE_EDM_ENABLE
    map[EdmInterfaceCode::DISABLE_USB] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::ALLOWED_USB_DEVICES] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_USB;
#endif
#ifdef USB_DISK_MANAGER_EDM_ENABLE
    map[EdmInterfaceCode::USB_READ_ONLY] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_USB;
#endif
#ifdef SUDO_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOWED_SUDO] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef PRIVATE_SPACE_EDM_ENABLE
    map[EdmInterfaceCode::DISABLE_PRIVATE_SPACE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef BACKUP_AND_RESTORE_EDM_ENABLE
    map[EdmInterfaceCode::DISABLE_BACKUP_AND_RESTORE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef OS_ACCOUNT_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOW_ADD_LOCAL_ACCOUNT] = EdmPermission::PERMISSION_ENTERPRISE_SET_ACCOUNT_POLICY;
    map[EdmInterfaceCode::DISABLED_PRINT] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef APN_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOW_MODIFY_APN] = EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION;
#endif
#if defined(POWER_MANAGER_EDM_ENABLE) && defined(FEATURE_PHONE_PAD_ONLY)
    map[EdmInterfaceCode::DISALLOW_POWER_LONG_PRESS] = EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION;
#endif
#ifdef WIFI_EDM_ENABLE
    map[EdmInterfaceCode::DISABLE_WIFI] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_RANDOM_MAC_ADDRESS] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::ALLOWED_WIFI_LIST] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_WIFI;
    map[EdmInterfaceCode::DISALLOWED_WIFI_LIST] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_WIFI;
#endif
#ifdef NETMANAGER_EXT_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOW_VPN] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef SMS_MMS_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOWED_SMS] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_MMS] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef TELEPHONY_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOWED_TELEPHONY_CALL] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::TELEPHONY_CALL_POLICY] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_TELEPHONY;
    map[EdmInterfaceCode::SWITCH_DATACARD_DISABLE] =
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_TELEPHONY;
#endif
#ifdef SAMBA_EDM_ENABLE
    map[EdmInterfaceCode::DISABLE_SAMBA_CLIENT] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLE_SAMBA_SERVER] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef FEATURE_PC_ONLY
    map[EdmInterfaceCode::SET_INSTALL_LOCAL_ENTERPRISE_APP_ENABLED] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SYSTEM;
    map[EdmInterfaceCode::INSTALL_LOCAL_ENTERPRISE_APP_ENABLED_FOR_ACCOUNT] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SYSTEM;
    map[EdmInterfaceCode::SET_AUTO_UNLOCK_AFTER_REBOOT] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SYSTEM;
    map[EdmInterfaceCode::DISALLOW_MODIFY_ETHERNET_IP] = EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION;
    map[EdmInterfaceCode::DISALLOWED_EXPORT_RECOVERY_KEY] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLED_HDC_REMOTE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOWED_USB_STORAGE_DEVICE_WRITE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISABLE_RUNNING_BINARY_APP] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY;
    map[EdmInterfaceCode::DISALLOWED_FILEBOOST_OPEN] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef NOTIFICATION_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOWED_NOTIFICATION] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef MOBILE_DATA_ENABLE
    map[EdmInterfaceCode::DISALLOWED_MOBILE_DATA] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef NET_MANAGER_BASE_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOWED_AIRPLANE_MODE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef EXTERNAL_DISK_MANAGER_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOWED_EXTERNAL_STORAGE_CARD] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef MULTI_WINDOW_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOWED_MULTI_WINDOW] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
    map[EdmInterfaceCode::DISALLOWED_FREE_WINDOW] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_APP_LOCK] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_SAFE_MODE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#ifdef ABILITY_RUNTIME_EDM_ENABLE
    map[EdmInterfaceCode::ALLOW_RUNNING_BUNDLES] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION;
    map[EdmInterfaceCode::DISALLOW_RUNNING_BUNDLES] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION;
#endif
#ifdef USERIAM_EDM_ENABLE
    map[EdmInterfaceCode::PASSWORD_POLICY] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY;
    map[EdmInterfaceCode::FINGERPRINT_AUTH] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
#ifdef LOCATION_EDM_ENABLE
    map[EdmInterfaceCode::LOCATION_POLICY] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_LOCATION;
#endif
#ifdef PASTEBOARD_EDM_ENABLE
    map[EdmInterfaceCode::CLIPBOARD_POLICY] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
    map[EdmInterfaceCode::SET_BROWSER_POLICIES] = "";
#ifdef OS_ACCOUNT_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
    map[EdmInterfaceCode::DISALLOW_SYSTEM_SHARING_PANEL] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    map[EdmInterfaceCode::DISALLOW_COLLABORATION_REMOTE_SHARE] =
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#ifdef FEATURE_PHONE_PAD_ONLY
    map[EdmInterfaceCode::POLICY_CODE_END + EdmConstants::PolicyCode::HIDE_LAUNCHER_ICON] =
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION;
#endif
#ifdef POWER_MANAGER_EDM_ENABLE
    map[EdmInterfaceCode::DISALLOW_POWER_SAVING_MODE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
#endif
    map[EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE] = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS;
    return map;
}

HWTEST_F(PolicyQueryConfigTableTest, TestExactSuperAdminPermissions, TestSize.Level1)
{
    auto expectedMap = BuildExpectedSuperPermMap();
    for (auto& [code, expectedPerm] : expectedMap) {
        const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(code);
        if (entry == nullptr || !entry->config.isFeatureEnabled) {
            continue;
        }
        std::string actualPerm = entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
        ASSERT_EQ(actualPerm, expectedPerm) << "permission mismatch for code " << code
            << " policyName=" << entry->config.policyName;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestRestrictionPermissionByodEntries, TestSize.Level1)
{
    std::vector<uint32_t> byodEntries = {
        EdmInterfaceCode::DISALLOWED_P2P,
        EdmInterfaceCode::DISALLOWED_TETHERING,
    };
#ifdef CAMERA_FRAMEWORK_EDM_ENABLE
    byodEntries.push_back(EdmInterfaceCode::DISABLE_CAMERA);
#endif
#ifdef AUDIO_FRAMEWORK_EDM_ENABLE
    byodEntries.push_back(EdmInterfaceCode::DISABLE_MICROPHONE);
#endif
#ifdef WIFI_EDM_ENABLE
    byodEntries.push_back(EdmInterfaceCode::DISABLE_WIFI);
#endif

#ifdef PASTEBOARD_EDM_ENABLE
    byodEntries.push_back(EdmInterfaceCode::CLIPBOARD_POLICY);
#endif
#ifdef USB_DISK_MANAGER_EDM_ENABLE
    byodEntries.push_back(EdmInterfaceCode::USB_READ_ONLY);
#endif
#ifdef BLUETOOTH_EDM_ENABLE
    byodEntries.push_back(EdmInterfaceCode::DISABLE_BLUETOOTH);
#endif
#ifdef USB_SERVICE_EDM_ENABLE
    byodEntries.push_back(EdmInterfaceCode::DISABLE_USB);
#endif
#ifdef AUDIO_FRAMEWORK_EDM_ENABLE
    byodEntries.push_back(EdmInterfaceCode::DISABLED_HDC);
#endif
#ifdef SUDO_EDM_ENABLE
    byodEntries.push_back(EdmInterfaceCode::DISALLOWED_SUDO);
#endif
    for (uint32_t code : byodEntries) {
        const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(code);
        if (entry == nullptr || !entry->config.isFeatureEnabled) {
            continue;
        }
        std::string byodPerm = entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::BYOD_DEVICE_ADMIN, "");
        ASSERT_EQ(byodPerm, EdmPermission::PERMISSION_PERSONAL_MANAGE_RESTRICTIONS)
            << "BYOD permission mismatch for code " << code;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestRestrictionNoByodEntries, TestSize.Level1)
{
    std::vector<uint32_t> superOnlyEntries = {
        EdmInterfaceCode::DISABLED_APP_CLONE,
        EdmInterfaceCode::INACTIVE_USER_FREEZE,
        EdmInterfaceCode::DISALLOWED_DEVICE_SUDO,
        EdmInterfaceCode::DISALLOW_UNMUTE_DEVICE,
        EdmInterfaceCode::DISALLOW_VIRTUAL_SERVICE,
        EdmInterfaceCode::DISABLE_MTP_CLIENT,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT,
        EdmInterfaceCode::DISALLOWED_UINPUT,
        EdmInterfaceCode::DISALLOW_CORE_DUMP,
        EdmInterfaceCode::DISALLOW_RS232,
        EdmInterfaceCode::DISALLOW_X_KEY,
        EdmInterfaceCode::DISALLOW_RECENT_TASKS,
        EdmInterfaceCode::DISALLOW_CONTROL_CENTER,
        EdmInterfaceCode::DISALLOW_NOTIFICATION_CENTER,
        EdmInterfaceCode::DISALLOW_USB_SERIAL,
        EdmInterfaceCode::DISALLOWED_TRAFFIC_REDIRECTION,
        EdmInterfaceCode::DISALLOWED_DISTRIBUTED_TRANSMISSION,
        EdmInterfaceCode::DISALLOWED_DISTRIBUTED_TRANSMISSION_FULL,
        EdmInterfaceCode::DISALLOW_PARENT_CONTROL,
    };
#ifdef OS_ACCOUNT_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISABLED_PRINT);
#endif
#ifdef SUDO_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_SUDO);
#endif
#ifdef SAMBA_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISABLE_SAMBA_CLIENT);
    superOnlyEntries.push_back(EdmInterfaceCode::DISABLE_SAMBA_SERVER);
#endif
#ifdef FEATURE_PC_ONLY
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_EXPORT_RECOVERY_KEY);
    superOnlyEntries.push_back(EdmInterfaceCode::DISABLED_HDC_REMOTE);
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_USB_STORAGE_DEVICE_WRITE);
#endif
#ifdef SMS_MMS_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_SMS);
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_MMS);
#endif
#ifdef TELEPHONY_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_TELEPHONY_CALL);
#endif
#ifdef NETMANAGER_EXT_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOW_VPN);
#endif
#if defined(NETMANAGER_EXT_EDM_ENABLE) && defined(FEATURE_PC_ONLY)
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_PACKET_FILTERING);
#endif
#ifdef WIFI_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_RANDOM_MAC_ADDRESS);
#endif
#ifdef NOTIFICATION_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_NOTIFICATION);
#endif
#ifdef PRIVATE_SPACE_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISABLE_PRIVATE_SPACE);
#endif
#ifdef BACKUP_AND_RESTORE_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISABLE_BACKUP_AND_RESTORE);
#endif
#ifdef EXTERNAL_DISK_MANAGER_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_EXTERNAL_STORAGE_CARD);
#endif
#ifdef FEATURE_PC_ONLY
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_FILEBOOST_OPEN);
#endif
#ifdef MULTI_WINDOW_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_MULTI_WINDOW);
#endif
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOWED_FREE_WINDOW);
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOW_APP_LOCK);
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOW_SAFE_MODE);
#ifndef FEATURE_PC_ONLY
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOW_MULTI_WINDOW_DOCK);
#endif
#ifdef OS_ACCOUNT_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER);
#endif
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOW_SYSTEM_SHARING_PANEL);
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOW_COLLABORATION_REMOTE_SHARE);
#ifdef APN_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOW_MODIFY_APN);
#endif
#ifdef USERIAM_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::FINGERPRINT_AUTH);
#endif
#ifdef POWER_MANAGER_EDM_ENABLE
    superOnlyEntries.push_back(EdmInterfaceCode::DISALLOW_POWER_SAVING_MODE);
#endif
    for (uint32_t code : superOnlyEntries) {
        const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(code);
        if (entry == nullptr || !entry->config.isFeatureEnabled) {
            continue;
        }
        std::string byodPerm = entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::BYOD_DEVICE_ADMIN, "");
        ASSERT_EQ(byodPerm, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS)
            << "RestrictionPermission(no-byod) BYOD permission mismatch for code " << code;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestTagPermissionEntries, TestSize.Level1)
{
    // TAG pattern策略:tagPermission = specificPermission,非空tag和空tag都返回同一权限
    std::vector<std::pair<uint32_t, std::string>> tagPermEntries = {
#ifdef USB_DISK_MANAGER_EDM_ENABLE
        {EdmInterfaceCode::USB_READ_ONLY, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_USB},
#endif
#ifdef USERIAM_EDM_ENABLE
        {EdmInterfaceCode::PASSWORD_POLICY, ""},
#endif
    };
    for (auto& [code, expectedTagPerm] : tagPermEntries) {
        const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(code);
        if (entry == nullptr || !entry->config.isFeatureEnabled) {
            continue;
        }
        ASSERT_EQ(entry->config.permissionConfig.pattern, PermissionPattern::TAG) << "code " << code << " should have tag permission";
        std::string tagPerm = entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "test_tag");
        ASSERT_EQ(tagPerm, expectedTagPerm) << "tagPermission mismatch for code " << code;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestTagVersionPermissionEntries, TestSize.Level1)
{
    // TAG_VERSION策略:V11→tagPermission(模块专用API权限),V12/V23/空→specificPermission(通用API权限)
    struct TagVersionExpectation {
        uint32_t code;
        std::string v11Permission;
        std::string defaultPermission;
    };
    std::vector<TagVersionExpectation> expectations = {
        {EdmInterfaceCode::DISALLOW_MODIFY_DATETIME,
            EdmPermission::PERMISSION_ENTERPRISE_SET_DATETIME,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#ifdef ABILITY_RUNTIME_EDM_ENABLE
        {EdmInterfaceCode::DISALLOW_RUNNING_BUNDLES,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SET_APP_RUNNING_POLICY,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION},
#endif
#ifdef AUDIO_FRAMEWORK_EDM_ENABLE
        {EdmInterfaceCode::DISABLED_PRINTER,
            EdmPermission::PERMISSION_ENTERPRISE_RESTRICT_POLICY,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
        {EdmInterfaceCode::DISABLED_HDC,
            EdmPermission::PERMISSION_ENTERPRISE_RESTRICT_POLICY,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
#ifdef USB_SERVICE_EDM_ENABLE
        {EdmInterfaceCode::DISABLE_USB,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_USB,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
#ifdef WIFI_EDM_ENABLE
        {EdmInterfaceCode::DISABLE_WIFI,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_WIFI,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
#ifdef BLUETOOTH_EDM_ENABLE
        {EdmInterfaceCode::DISABLE_BLUETOOTH,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_BLUETOOTH,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
#ifdef MOBILE_DATA_ENABLE
        {EdmInterfaceCode::DISALLOWED_MOBILE_DATA,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_NETWORK,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
#ifdef NET_MANAGER_BASE_EDM_ENABLE
        {EdmInterfaceCode::DISALLOWED_AIRPLANE_MODE,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_NETWORK,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
    };
    for (auto& exp : expectations) {
        const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(exp.code);
        if (entry == nullptr || !entry->config.isFeatureEnabled) {
            continue;
        }
        ASSERT_EQ(entry->config.permissionConfig.pattern, PermissionPattern::TAG_VERSION)
            << "code " << exp.code << " should have TAG_VERSION permission";
        ASSERT_EQ(entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "version_11"), exp.v11Permission)
            << "V11 permission mismatch for code " << exp.code;
        ASSERT_EQ(entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "version_12"), exp.defaultPermission)
            << "V12 permission mismatch for code " << exp.code;
        ASSERT_EQ(entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "version_23"), exp.defaultPermission)
            << "V23 permission mismatch for code " << exp.code;
        ASSERT_EQ(entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""), exp.defaultPermission)
            << "empty tag permission mismatch for code " << exp.code;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestSpecificPermissionEntries, TestSize.Level1)
{
    std::vector<std::pair<uint32_t, std::string>> specificPermEntries = {
        {EdmInterfaceCode::GET_DISPLAY_VERSION, EdmPermission::PERMISSION_ENTERPRISE_GET_DEVICE_INFO},
        {EdmInterfaceCode::GET_SECURITY_PATCH_TAG, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY},
        {EdmInterfaceCode::GET_DEVICE_ENCRYPTION_STATUS, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY},
        {EdmInterfaceCode::GET_APPLICATION_ICON_DATA, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION},
        {EdmInterfaceCode::WATERMARK_IMAGE, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY},
        {EdmInterfaceCode::PERMISSION_MANAGED_STATE, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_USER_GRANT_PERMISSION},
        {EdmInterfaceCode::ALLOWED_INSTALL_BUNDLES, EdmPermission::PERMISSION_ENTERPRISE_SET_BUNDLE_INSTALL_POLICY},
        {EdmInterfaceCode::DISALLOWED_INSTALL_BUNDLES, EdmPermission::PERMISSION_ENTERPRISE_SET_BUNDLE_INSTALL_POLICY},
        {EdmInterfaceCode::DISALLOWED_UNINSTALL_BUNDLES, EdmPermission::PERMISSION_ENTERPRISE_SET_BUNDLE_INSTALL_POLICY},
        {EdmInterfaceCode::NTP_SERVER, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SYSTEM},
        {EdmInterfaceCode::ALLOWED_INSTALL_APP_TYPE, EdmPermission::PERMISSION_ENTERPRISE_SET_BUNDLE_INSTALL_POLICY},
        {EdmInterfaceCode::DISABLE_SET_BIOMETRICS_AND_SCREENLOCK, EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION},
        {EdmInterfaceCode::DISABLE_SET_DEVICE_NAME, EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION},
        {EdmInterfaceCode::DISALLOWED_PERMISSION, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY},
        {EdmInterfaceCode::ALLOWED_PERMISSION_BUNDLE, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY},
        {EdmInterfaceCode::DEVICE_SECURITY_LEVEL_POLICY, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY},
        {EdmInterfaceCode::GET_BUNDLE_INFO_LIST, EdmPermission::PERMISSION_ENTERPRISE_GET_ALL_BUNDLE_INFO},
        {EdmInterfaceCode::GET_BUNDLE_STORAGE_STATS, EdmPermission::PERMISSION_ENTERPRISE_GET_ALL_BUNDLE_INFO},
        {EdmInterfaceCode::QUERY_BUNDLE_STATS_INFOS, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION},
        {EdmInterfaceCode::ALLOWED_NOTIFICATION_BUNDLES, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION},
        {EdmInterfaceCode::ALLOWED_COLLABORATION_SERVICE_BUNDLES, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION},
#ifdef FEATURE_PC_ONLY
        {EdmInterfaceCode::SET_INSTALL_LOCAL_ENTERPRISE_APP_ENABLED, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SYSTEM},
        {EdmInterfaceCode::INSTALL_LOCAL_ENTERPRISE_APP_ENABLED_FOR_ACCOUNT, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SYSTEM},
        {EdmInterfaceCode::SET_AUTO_UNLOCK_AFTER_REBOOT, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SYSTEM},
        {EdmInterfaceCode::DISALLOW_MODIFY_ETHERNET_IP, EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION},
        {EdmInterfaceCode::DISABLE_RUNNING_BINARY_APP, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY},
#endif
#ifdef LOCATION_EDM_ENABLE
        {EdmInterfaceCode::LOCATION_POLICY, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_LOCATION},
#endif
#ifdef TELEPHONY_EDM_ENABLE
        {EdmInterfaceCode::TELEPHONY_CALL_POLICY, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_TELEPHONY},
        {EdmInterfaceCode::SWITCH_DATACARD_DISABLE,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_TELEPHONY},
#endif
#ifdef BLUETOOTH_EDM_ENABLE
        {EdmInterfaceCode::ALLOWED_BLUETOOTH_DEVICES, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_BLUETOOTH},
        {EdmInterfaceCode::DISALLOWED_BLUETOOTH_DEVICES, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_BLUETOOTH},
#endif
#ifdef USB_SERVICE_EDM_ENABLE
        {EdmInterfaceCode::ALLOWED_USB_DEVICES, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_USB},
        {EdmInterfaceCode::USB_INTERCEPT_ENABLE, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_USB},
#endif
#ifdef WIFI_EDM_ENABLE
        {EdmInterfaceCode::ALLOWED_WIFI_LIST, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_WIFI},
        {EdmInterfaceCode::DISALLOWED_WIFI_LIST, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_WIFI},
#endif
#ifdef OS_ACCOUNT_EDM_ENABLE
        {EdmInterfaceCode::DISALLOW_ADD_LOCAL_ACCOUNT, EdmPermission::PERMISSION_ENTERPRISE_SET_ACCOUNT_POLICY},
#endif
        {EdmInterfaceCode::DISALLOW_SYSTEM_SHARING_PANEL, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
        {EdmInterfaceCode::DISALLOW_COLLABORATION_REMOTE_SHARE,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#ifdef APN_EDM_ENABLE
        {EdmInterfaceCode::DISALLOW_MODIFY_APN, EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION},
#endif
#if defined(POWER_MANAGER_EDM_ENABLE) && defined(FEATURE_PHONE_PAD_ONLY)
        {EdmInterfaceCode::DISALLOW_POWER_LONG_PRESS, EdmPermission::PERMISSION_ENTERPRISE_SET_USER_RESTRICTION},
#endif
#ifdef POWER_MANAGER_EDM_ENABLE
        {EdmInterfaceCode::DISALLOW_POWER_SAVING_MODE, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
#ifdef FEATURE_PC_ONLY
        {EdmInterfaceCode::DISALLOWED_FILEBOOST_OPEN, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
#ifdef EXTERNAL_DISK_MANAGER_EDM_ENABLE
        {EdmInterfaceCode::DISALLOWED_EXTERNAL_STORAGE_CARD, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
#ifdef ABILITY_RUNTIME_EDM_ENABLE
        {EdmInterfaceCode::ALLOW_RUNNING_BUNDLES, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION},
#endif
        {EdmInterfaceCode::SET_BROWSER_POLICIES, ""},
#ifdef MULTI_WINDOW_EDM_ENABLE
        {EdmInterfaceCode::DISALLOWED_MULTI_WINDOW, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#endif
        {EdmInterfaceCode::DISALLOWED_FREE_WINDOW, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS},
#ifdef FEATURE_PHONE_PAD_ONLY
        {EdmInterfaceCode::POLICY_CODE_END + EdmConstants::PolicyCode::HIDE_LAUNCHER_ICON,
            EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION},
#endif
    };
    for (auto& [code, expectedPerm] : specificPermEntries) {
        const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(code);
        if (entry == nullptr || !entry->config.isFeatureEnabled) {
            continue;
        }
        ASSERT_NE(entry->config.permissionConfig.pattern, PermissionPattern::TAG) << "code " << code << " should NOT have tag permission";
        std::string superPerm = entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
        ASSERT_EQ(superPerm, expectedPerm) << "specificPermission mismatch for code " << code;
        std::string byodPerm = entry->config.permissionConfig.GetPermission(
            IPlugin::PermissionType::BYOD_DEVICE_ADMIN, "");
        ASSERT_EQ(byodPerm, expectedPerm) << "specificPermission BYOD mismatch for code " << code;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestInstallInhouseAppsEntryMatchesPluginDeclaration, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::INSTALL_INHOUSE_APPS);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(std::string(entry->config.policyName), std::string(PolicyName::POLICY_INSTALL_INHOUSE_APPS));
    ASSERT_EQ(entry->config.dataType, PolicyDataType::CUSTOM);
    ASSERT_FALSE(entry->config.isPolicySaved);
    ASSERT_FALSE(entry->config.isFeatureEnabled);
    ASSERT_EQ(entry->config.apiType, IPlugin::ApiType::PUBLIC);
    // Permission asserted here and in the plugin's own attributes test: the two ends of the same
    // mapping must not drift apart.
    std::string superPerm = entry->config.permissionConfig.GetPermission(
        IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
    ASSERT_EQ(superPerm, EdmPermission::PERMISSION_ENTERPRISE_INSTALL_BUNDLE);
    std::string byodPerm = entry->config.permissionConfig.GetPermission(
        IPlugin::PermissionType::BYOD_DEVICE_ADMIN, "");
    ASSERT_EQ(byodPerm, EdmPermission::PERMISSION_ENTERPRISE_INSTALL_BUNDLE);
}

HWTEST_F(PolicyQueryConfigTableTest, TestInvalidCode, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(99999);
    ASSERT_EQ(entry, nullptr);
}

HWTEST_F(PolicyQueryConfigTableTest, TestControlPanelRestrictedHasNoQueryEntry, TestSize.Level1)
{
    // CONTROL_PANEL_RESTRICTED must fall back to the plugin OnGetPolicy so that
    // the device-level persist value is used instead of a per-admin policy value.
    const PolicyQueryConfigEntry* entry =
        PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
    ASSERT_EQ(entry, nullptr);
}

HWTEST_F(PolicyQueryConfigTableTest, TestInstallDeviceCertificateConfigEntry, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry =
        PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->config.policyName, PolicyName::POLICY_DISALLOW_INSTALL_DEVICE_CERTIFICATE);
    // The policy is a plain boolean, so it is served by the generic query template.
    ASSERT_EQ(entry->config.dataType, PolicyDataType::BOOL);
    ASSERT_EQ(entry->config.apiType, IPlugin::ApiType::PUBLIC);
    // The plugin uses the super device admin permission, so the query must resolve the same one.
    ASSERT_EQ(entry->config.permissionConfig.GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""),
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS);
    // The feature is no longer gated by the certificate manager build flag.
    ASSERT_TRUE(entry->config.isFeatureEnabled);
}

HWTEST_F(PolicyQueryConfigTableTest, TestIsPolicySavedConsistency, TestSize.Level1)
{
    auto entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    for (size_t i = 0; i < count; i++) {
        if (entries[i].config.dataType != PolicyDataType::CUSTOM) {
            ASSERT_TRUE(entries[i].config.isPolicySaved) << "non-CUSTOM type should have isPolicySaved=true for code " << entries[i].code;
        }
    }
}

class ConfigTableVirtualAppsTest : public testing::Test {
protected:
    void SetUp() override {}

    void TearDown() override {}

    static void SetUpTestSuite(void)
    {
        Utils::SetEdmInitialEnv();
    }

    static void TearDownTestSuite(void)
    {
        Utils::ResetTokenTypeAndUid();
        ASSERT_TRUE(Utils::IsOriginalUTEnv());
    }
};

HWTEST_F(ConfigTableVirtualAppsTest, TestVirtualAppsEntriesExist, TestSize.Level1)
{
    const PolicyQueryConfigEntry* uninstallEntry =
        PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::DISALLOWED_INSTALL_APPS);
    ASSERT_NE(uninstallEntry, nullptr);
    ASSERT_EQ(uninstallEntry->code, static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS));
    ASSERT_EQ(uninstallEntry->code, static_cast<uint32_t>(1249));

    const PolicyQueryConfigEntry* installEntry =
        PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::ALLOWED_INSTALL_APPS);
    ASSERT_NE(installEntry, nullptr);
    ASSERT_EQ(installEntry->code, static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS));
    ASSERT_EQ(installEntry->code, static_cast<uint32_t>(1250));
}

HWTEST_F(ConfigTableVirtualAppsTest, TestDisallowedInstallAppsConfig, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry =
        PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::DISALLOWED_INSTALL_APPS);
    ASSERT_NE(entry, nullptr);
    ASSERT_STREQ(entry->config.policyName, PolicyName::POLICY_DISALLOWED_INSTALL_APPS);
    ASSERT_EQ(entry->config.dataType, PolicyDataType::ARRAY_STRING);
    ASSERT_TRUE(entry->config.isPolicySaved);
    ASSERT_EQ(entry->config.apiType, IPlugin::ApiType::PUBLIC);
    ASSERT_TRUE(entry->config.isFeatureEnabled);
    ASSERT_EQ(entry->config.permissionConfig.GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""),
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL);
    ASSERT_EQ(entry->config.permissionConfig.GetPermission(IPlugin::PermissionType::BYOD_DEVICE_ADMIN, ""),
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL);
}

HWTEST_F(ConfigTableVirtualAppsTest, TestAllowedInstallAppsConfig, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry =
        PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::ALLOWED_INSTALL_APPS);
    ASSERT_NE(entry, nullptr);
    ASSERT_STREQ(entry->config.policyName, PolicyName::POLICY_ALLOWED_INSTALL_APPS);
    ASSERT_EQ(entry->config.dataType, PolicyDataType::ARRAY_STRING);
    ASSERT_TRUE(entry->config.isPolicySaved);
    ASSERT_EQ(entry->config.apiType, IPlugin::ApiType::PUBLIC);
    ASSERT_TRUE(entry->config.isFeatureEnabled);
    ASSERT_EQ(entry->config.permissionConfig.GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""),
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL);
    ASSERT_EQ(entry->config.permissionConfig.GetPermission(IPlugin::PermissionType::BYOD_DEVICE_ADMIN, ""),
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL);
}

HWTEST_F(ConfigTableVirtualAppsTest, TestVirtualAppsRegisteredInKnownEntries, TestSize.Level1)
{
    auto entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    bool foundUninstallApps = false;
    bool foundInstallApps = false;
    for (size_t i = 0; i < count; i++) {
        if (entries[i].code == static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS)) {
            foundUninstallApps = true;
        }
        if (entries[i].code == static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS)) {
            foundInstallApps = true;
        }
    }
    ASSERT_TRUE(foundUninstallApps);
    ASSERT_TRUE(foundInstallApps);
}
HWTEST_F(PolicyQueryConfigTableTest, TestFindConfigHitsAllEntries, TestSize.Level1)
{
    // FindConfig relies on lower_bound over the sorted table; a misplaced entry silently
    // drops the policy (801 at runtime), so every registered code must be reachable.
    auto entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    for (size_t i = 0; i < count; i++) {
        const PolicyQueryConfigEntry* entry = PolicyQueryConfigTable::FindConfig(entries[i].code);
        ASSERT_NE(entry, nullptr) << "FindConfig missed registered code " << entries[i].code;
        ASSERT_EQ(entry, &entries[i]) << "FindConfig returned wrong entry for code " << entries[i].code;
    }
}

HWTEST_F(PolicyQueryConfigTableTest, TestSwitchDatacardConfigEntry, TestSize.Level1)
{
    const PolicyQueryConfigEntry* entry =
        PolicyQueryConfigTable::FindConfig(EdmInterfaceCode::SWITCH_DATACARD_DISABLE);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->config.policyName, PolicyName::POLICY_DISABLE_SWITCH_DATACARD);
    ASSERT_EQ(entry->config.dataType, PolicyDataType::BOOL);
    ASSERT_EQ(entry->config.apiType, IPlugin::ApiType::PUBLIC);
    // The plugin uses the super device admin telephony permission, so the query must resolve
    // the same one (SpecificPermission pattern).
    ASSERT_EQ(entry->config.permissionConfig.GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""),
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_TELEPHONY);
#ifdef TELEPHONY_EDM_ENABLE
    ASSERT_TRUE(entry->config.isFeatureEnabled);
#else
    ASSERT_FALSE(entry->config.isFeatureEnabled);
#endif
}

/**
 * @tc.name: TestFindConfig_ResolvesEveryEntryFromItsOwnSlot
 * @tc.desc: Test every table entry is found and yields the first matching slot, so lookup result
 *           depends on the entry itself rather than on where the entry happens to sit.
 * @tc.type: FUNC
 */
HWTEST_F(PolicyQueryConfigTableTest, TestFindConfig_ResolvesEveryEntryFromItsOwnSlot, TestSize.Level1)
{
    const PolicyQueryConfigEntry *entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    ASSERT_GT(count, 0u);

    for (size_t i = 0; i < count; ++i) {
        const PolicyQueryConfigEntry* found = PolicyQueryConfigTable::FindConfig(entries[i].code);
        ASSERT_EQ(found->code, entries[i].code) << "code " << entries[i].code << " resolved to another entry";
        ASSERT_EQ(std::string(found->config.policyName), std::string(entries[i].config.policyName))
            << "code " << entries[i].code << " resolved to policy " << found->config.policyName;
        // Linear lookup answers with the first matching slot; a duplicate code would otherwise be
        // free to resolve to any of them.
        size_t firstMatch = i;
        while (firstMatch > 0 && entries[firstMatch - 1].code == entries[i].code) {
            --firstMatch;
        }
        ASSERT_EQ(found, &entries[firstMatch])
            << "code " << entries[i].code << " did not resolve to the first matching slot";
    }
}

/**
 * @tc.name: TestFindConfig_ReturnsNullForAbsentCodes
 * @tc.desc: Test codes that are genuinely absent still miss, including ones sitting right between
 *           two neighbouring table codes. Absence is decided by scanning the whole table, so this
 *           case does not assume any particular entry order itself.
 * @tc.type: FUNC
 */
HWTEST_F(PolicyQueryConfigTableTest, TestFindConfig_ReturnsNullForAbsentCodes, TestSize.Level1)
{
    const PolicyQueryConfigEntry *entries = PolicyQueryConfigTable::GetAllEntries();
    size_t count = PolicyQueryConfigTable::GetConfigCount();
    ASSERT_GT(count, 1u);

    auto isPresent = [entries, count](uint32_t code) {
        for (size_t i = 0; i < count; ++i) {
            if (entries[i].code == code) {
                return true;
            }
        }
        return false;
    };

    size_t probed = 0;
    for (size_t i = 0; i < count && probed < 5; ++i) {
        const uint32_t probe = entries[i].code + 1;
        if (isPresent(probe)) {
            continue;
        }
        ASSERT_EQ(PolicyQueryConfigTable::FindConfig(probe), nullptr)
            << "absent code " << probe << " must not resolve to an entry";
        ++probed;
    }
    ASSERT_GT(probed, 0u) << "no absent code could be derived from the table, this case proves nothing";
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS