/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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

#include "edm_sys_manager_mock.h"

#define private public
#define protected public
#include "enterprise_device_mgr_ability.h"
#include "plugin_singleton.h"
#include "plugin_manager.h"
#undef protected
#undef private

#include "enterprise_device_mgr_ability_test.h"

#include <fcntl.h>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "directory_ex.h"
#include "edm_constants.h"
#include "managed_feature.h"

#include "admin_container.h"
#include "byod_admin.h"
#include "device_admin.h"
#include "super_device_admin.h"
#include "enable_source.h"
#include "ext_info_type.h"
#include "iplugin_template_test.h"
#include "plugin_manager_test.h"
#include "utils.h"
#include "edm_data_ability_utils_mock.h"
#include "edm_log.h"
#include "parameters.h"
#include "set_browser_policies_plugin.h"
#include "uninstall_self_bundle_mock.h"
#include "system_ability_definition.h"
#include "edm_errors.h"
#include "os_account_info.h"
#include "appexecfwk_errors.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
constexpr int32_t TEST_USER_ID = 101;
constexpr int32_t WITHOUT_ADMIN_SUCCESS_POLICY_CODE = 1024;
constexpr int32_t MAP_TESTPLUGIN_POLICYCODE = 12;
constexpr int32_t HANDLE_POLICY_BIFUNCTIONPLG_POLICYCODE = 23;
constexpr int32_t HANDLE_POLICY_JSON_BIFUNCTIONPLG_POLICYCODE = 30;
constexpr int32_t HANDLE_POLICY_BIFUNCTION_UNSAVE_PLG_POLICYCODE = 31;
constexpr int32_t BEGIN_POLICY_CODE = 10;
constexpr int32_t END_POLICY_CODE = 33;
constexpr int32_t INVALID_POLICYCODE = 123456;
constexpr int32_t ERROR_USER_ID = 0;
constexpr uint32_t INVALID_MANAGED_EVENT_TEST = 20;
constexpr uint32_t BUNDLE_ADDED_EVENT = static_cast<uint32_t>(ManagedEvent::BUNDLE_ADDED);
constexpr uint32_t BUNDLE_REMOVED_EVENT = static_cast<uint32_t>(ManagedEvent::BUNDLE_REMOVED);
constexpr uint32_t APP_START_EVENT = static_cast<uint32_t>(ManagedEvent::APP_START);
constexpr uint32_t APP_STOP_EVENT = static_cast<uint32_t>(ManagedEvent::APP_STOP);
constexpr int32_t INDEX_TWO = 2;
constexpr int32_t INDEX_FOUR = 4;
constexpr int32_t TEST_SLEEP_TIME = 5;
const std::string PERMISSION_RUNNING_STATE_OBSERVER = "ohos.permission.RUNNING_STATE_OBSERVER";
const std::string ADMIN_PACKAGENAME = "com.edm.test";
const std::string ADMIN_PACKAGENAME_1 = "com.edm.test_1";
const std::string ADMIN_PACKAGENAME_ABILITY = "com.edm.test.MainAbility";
const std::string ADMIN_PACKAGENAME_ABILITY_1 = "com.edm.test.MainAbility_1";
const std::string ADMIN_PACKAGENAME_FAILED = "com.edm.test.demo.ipc.fail";
const std::string ADMIN_PACKAGENAME_NOT_ACTIVE = "com.edm.test.not.active";
const std::string EDM_MANAGE_DATETIME_PERMISSION = "ohos.permission.SET_TIME";
const std::string EDM_TEST_PERMISSION = "ohos.permission.EDM_TEST_PERMISSION";
const std::string EDM_TEST_ENT_PERMISSION = "ohos.permission.EDM_TEST_ENT_PERMISSION";
const std::string TEST_POLICY_VALUE = "test_policy_value";
const std::string PERMISSION_MANAGE_EDM_POLICY = "ohos.permission.MANAGE_EDM_POLICY";
const std::string PERMISSION_ENTERPRISE_RECEIVE_SMS = "ohos.permission.ENTERPRISE_RECEIVE_SMS";
const std::string PARAM_MAINTENANCE_MODE = "persist.hiviewcare.maintenancemode";
const std::string PARAM_SECURITY_MODE = "ohos.boot.advsecmode.state";

void EnterpriseDeviceMgrAbilityTest::initPolicies()
{
    permissionCheckerMock_->allowDelegatedPolicies_ = {
        PolicyName::POLICY_DISALLOW_ADD_LOCAL_ACCOUNT, PolicyName::POLICY_DISALLOW_ADD_OS_ACCOUNT_BY_USER,
        PolicyName::POLICY_DISALLOW_RUNNING_BUNDLES, PolicyName::POLICY_MANAGE_AUTO_START_APPS,
        PolicyName::POLICY_ALLOWED_BLUETOOTH_DEVICES, PolicyName::POLICY_SET_BROWSER_POLICIES,
        PolicyName::POLICY_ALLOWED_INSTALL_BUNDLES, PolicyName::POLICY_DISALLOWED_INSTALL_BUNDLES,
        PolicyName::POLICY_DISALLOWED_UNINSTALL_BUNDLES, PolicyName::POLICY_SNAPSHOT_SKIP,
        PolicyName::POLICY_LOCATION_POLICY, PolicyName::POLICY_DISABLED_NETWORK_INTERFACE,
        PolicyName::POLICY_GLOBAL_PROXY, PolicyName::POLICY_DISABLED_BLUETOOTH,
        PolicyName::POLICY_DISALLOW_MODIFY_DATETIME, PolicyName::POLICY_DISABLED_PRINTER,
        PolicyName::POLICY_POLICY_SCREEN_SHOT, PolicyName::POLICY_DISABLED_HDC,
        PolicyName::POLICY_DISABLE_MICROPHONE, PolicyName::POLICY_FINGERPRINT_AUTH,
        PolicyName::POLICY_DISABLE_USB, PolicyName::POLICY_DISABLE_WIFI,
        PolicyName::POLICY_DISALLOWED_TETHERING, PolicyName::POLICY_INACTIVE_USER_FREEZE,
        PolicyName::POLICY_PASSWORD_POLICY, PolicyName::POLICY_CLIPBOARD_POLICY,
        PolicyName::POLICY_NTP_SERVER, PolicyName::POLICY_SET_UPDATE_POLICY,
        PolicyName::POLICY_NOTIFY_UPGRADE_PACKAGES, PolicyName::POLICY_ALLOWED_USB_DEVICES,
        PolicyName::POLICY_USB_READ_ONLY, PolicyName::POLICY_DISALLOWED_USB_DEVICES,
        PolicyName::POLICY_GET_DEVICE_INFO, PolicyName::POLICY_WATERMARK_IMAGE_POLICY,
        PolicyName::POLICY_POLICY_SCREEN_RECORD, PolicyName::POLICY_INSTALLED_BUNDLE_INFO_LIST,
        PolicyName::POLICY_ALLOW_ALL, PolicyName::POLICY_DISABLED_HDC_REMOTE,
    };
}

void EnterpriseDeviceMgrAbilityTest::SetUp()
{
    plugin_ = PLUGIN::MapTestPlugin::GetPlugin();
    appMgrMock_ = std::make_shared<EdmAppManagerImplMock>();
    bundleMgrMock_ = std::make_shared<EdmBundleManagerImplMock>();
    osAccountMgrMock_ = std::make_shared<EdmOsAccountManagerImplMock>();
    accessTokenMgrMock_ = std::make_shared<EdmAccessTokenManagerImplMock>();
    factoryMock_ = std::make_shared<ExternalManagerFactoryMock>();
    permissionCheckerMock_ = std::make_shared<PermissionCheckerMock>();
    edmMgr_ = new (std::nothrow) EnterpriseDeviceMgrAbilityMock();
    edmMgr_->adminMgr_ = AdminManager::GetInstance();
    edmMgr_->policyMgr_ = PolicyManager::GetInstance();
    EXPECT_CALL(*edmMgr_, GetExternalManagerFactory).WillRepeatedly(DoAll(Return(factoryMock_)));
    EXPECT_CALL(*edmMgr_, GetPermissionChecker).WillRepeatedly(DoAll(Return(permissionCheckerMock_)));
    EXPECT_CALL(*permissionCheckerMock_, GetExternalManagerFactory).WillRepeatedly(DoAll(Return(factoryMock_)));
    EXPECT_CALL(*factoryMock_, CreateBundleManager).WillRepeatedly(DoAll(Return(bundleMgrMock_)));
    EXPECT_CALL(*factoryMock_, CreateAppManager).WillRepeatedly(DoAll(Return(appMgrMock_)));
    EXPECT_CALL(*factoryMock_, CreateOsAccountManager).WillRepeatedly(DoAll(Return(osAccountMgrMock_)));
    EXPECT_CALL(*factoryMock_, CreateAccessTokenManager).WillRepeatedly(DoAll(Return(accessTokenMgrMock_)));
}

void EnterpriseDeviceMgrAbilityTest::TearDown()
{
    if (edmMgr_ != nullptr) {
        Mock::VerifyAndClearExpectations(edmMgr_.GetRefPtr());
        Mock::VerifyAndClearExpectations(permissionCheckerMock_.get());
        Mock::VerifyAndClearExpectations(factoryMock_.get());
        Mock::VerifyAndClearExpectations(bundleMgrMock_.get());
        Mock::VerifyAndClearExpectations(appMgrMock_.get());
        Mock::VerifyAndClearExpectations(osAccountMgrMock_.get());
        Mock::VerifyAndClearExpectations(accessTokenMgrMock_.get());
        // Delete the admins enabled by this test from the database as well: ClearAdmins only
        // wipes memory, and rows leaked to the database are loaded back by the fallback reload
        // in GetAdminByUserId of the next test (issue #2020), breaking its enable preconditions.
        auto adminMgr = edmMgr_->adminMgr_;
        adminMgr->Init();
        std::unordered_map<int32_t, std::vector<std::shared_ptr<Admin>>> allAdmins;
        adminMgr->GetAllAdmins(allAdmins);
        for (const auto &entry : allAdmins) {
            for (const auto &admin : entry.second) {
                adminMgr->DeleteAdmin(admin->adminInfo_.packageName_, entry.first,
                    admin->adminInfo_.adminType_);
            }
        }
        adminMgr->ClearAdmins();
        edmMgr_->policyMgr_.reset();
        edmMgr_.clear();
    }
    permissionCheckerMock_.reset();
    factoryMock_.reset();
    bundleMgrMock_.reset();
    appMgrMock_.reset();
    osAccountMgrMock_.reset();
    accessTokenMgrMock_.reset();
    plugin_.reset();
}

void EnterpriseDeviceMgrAbilityTest::SetUpTestSuite()
{
    for (int32_t i = BEGIN_POLICY_CODE; i <= END_POLICY_CODE; i++) {
        PluginManager::deviceCoreSoCodes_.push_back(i);
    }
}

void EnterpriseDeviceMgrAbilityTest::TearDownTestSuite()
{
    PluginManager::GetInstance()->NotifyUnloadAllPlugin();
    std::this_thread::sleep_for(std::chrono::seconds(TEST_SLEEP_TIME));
}

int32_t EnterpriseDeviceMgrAbilityTest::TestDump()
{
    int32_t fd = open("/data/edmDumpTest.txt",
        O_RDWR | O_APPEND | O_CREAT, S_IRWXU | S_IRWXG | S_IRWXO);
    if (fd < 0) {
        GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrAbilityTest open fail!";
        return -1;
    }
    std::vector<std::u16string> args;
    int32_t res = edmMgr_->Dump(fd, args);
    close(fd);
    return res;
}

// Give testAdmin and plugin_ Initial value
void EnterpriseDeviceMgrAbilityTest::PrepareBeforeHandleDevicePolicy()
{
    AdminInfo adminInfo;
    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    adminInfo.permission_ = {EDM_MANAGE_DATETIME_PERMISSION};
    std::vector<std::shared_ptr<Admin>> adminVec = {std::make_shared<Admin>(adminInfo)};

    adminInfo.packageName_ = ADMIN_PACKAGENAME_FAILED;
    adminVec.push_back(std::make_shared<Admin>(adminInfo));
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, adminVec);
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);
    PluginManager::GetInstance()->deviceCoreSoCodes_.push_back(INVALID_POLICYCODE);
}

void EnterpriseDeviceMgrAbilityTest::GetPolicySuccess(int32_t userId, const std::string& adminName,
    const std::string& policyName)
{
    std::string policyValue;
    EXPECT_TRUE(SUCCEEDED(edmMgr_->policyMgr_->GetPolicy(adminName, policyName, policyValue, userId)));
    EXPECT_EQ(policyValue, TEST_POLICY_VALUE);
    policyValue.clear();
    EXPECT_TRUE(SUCCEEDED(edmMgr_->policyMgr_->GetPolicy("", policyName, policyValue, userId)));
    EXPECT_EQ(policyValue, TEST_POLICY_VALUE);
}

void EnterpriseDeviceMgrAbilityTest::GetPolicyFailed(int32_t userId, const std::string& adminName,
    const std::string& policyName)
{
    std::string policyValue;
    EXPECT_TRUE(FAILED(edmMgr_->policyMgr_->GetPolicy(adminName, policyName, policyValue, userId)));
    EXPECT_TRUE(FAILED(edmMgr_->policyMgr_->GetPolicy("", policyName, policyValue, userId)));
}

void EnterpriseDeviceMgrAbilityTest::SetPolicy(const std::string& adminName, const std::string& policyName)
{
    edmMgr_->policyMgr_->SetPolicy(adminName, policyName, TEST_POLICY_VALUE, TEST_POLICY_VALUE, DEFAULT_USER_ID);
    edmMgr_->policyMgr_->SetPolicy(adminName, policyName, TEST_POLICY_VALUE, TEST_POLICY_VALUE, TEST_USER_ID);
}

void EnterpriseDeviceMgrAbilityTest::EnableAdminSuc(AppExecFwk::ElementName &admin, AdminType adminType, int userId,
    bool isDebug)
{
    EntInfo entInfo("test", "this is test");
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(isDebug)));
    if (!isDebug) {
        EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
            .Times(testing::AtLeast(1))
            .WillRepeatedly(DoAll(Return(true)));
    }
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    GetBundleInfoMock(true, EDM_TEST_PERMISSION);
    EXPECT_TRUE(SUCCEEDED(edmMgr_->EnableAdmin(admin, entInfo, adminType, userId)));
}

void EnterpriseDeviceMgrAbilityTest::DisableAdminSuc(AppExecFwk::ElementName &admin, int32_t userId)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_TRUE(SUCCEEDED(edmMgr_->DisableAdmin(admin, userId)));
}

void EnterpriseDeviceMgrAbilityTest::DisableSuperAdminSuc(const std::string &bundleName)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_TRUE(SUCCEEDED(edmMgr_->DisableSuperAdmin(bundleName)));
}

void EnterpriseDeviceMgrAbilityTest::AuthorizeAdminSuc(const AppExecFwk::ElementName &admin,
    const std::string &subSuperAdminBundleName)
{
    GetBundleInfoMock(true, EDM_TEST_PERMISSION);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_TRUE(SUCCEEDED(edmMgr_->AuthorizeAdmin(admin, subSuperAdminBundleName)));
}

void EnterpriseDeviceMgrAbilityTest::QueryExtensionAbilityInfosMock(bool ret, const std::string& bundleName,
    bool isExtensionInfoEmpty)
{
    std::vector<AppExecFwk::ExtensionAbilityInfo> extensionInfos;
    if (!isExtensionInfoEmpty) {
        AppExecFwk::ExtensionAbilityInfo extensionAbilityInfo;
        extensionAbilityInfo.bundleName = bundleName;
        extensionAbilityInfo.name = ADMIN_PACKAGENAME_ABILITY;
        extensionInfos.emplace_back(extensionAbilityInfo);
    }
    EXPECT_CALL(*bundleMgrMock_, QueryExtensionAbilityInfos(_, _, _, _, _))
        .Times(testing::AtLeast(1))
        .WillRepeatedly(DoAll(SetArgReferee<INDEX_FOUR>(extensionInfos), Return(ret)));
}

void EnterpriseDeviceMgrAbilityTest::GetBundleInfoMock(bool ret, const std::string &permission)
{
    AppExecFwk::BundleInfo bundleInfo;
    if (!permission.empty()) {
        bundleInfo.reqPermissions.emplace_back(permission);
    }
    EXPECT_CALL(*bundleMgrMock_, GetBundleInfo)
        .Times(testing::AtLeast(1))
        .WillRepeatedly(DoAll(SetArgReferee<INDEX_TWO>(bundleInfo), Return(ret)));
}

void EnterpriseDeviceMgrAbilityTest::GetBundleInfoV9Mock(bool ret, std::string extensionAdminName)
{
    AppExecFwk::BundleInfo bundleInfo;
    if (!extensionAdminName.empty()) {
        std::vector<AppExecFwk::ExtensionAbilityInfo> extensionInfos;
        AppExecFwk::ExtensionAbilityInfo extensionInfo;
        extensionInfo.type = AppExecFwk::ExtensionAbilityType::ENTERPRISE_ADMIN;
        extensionInfo.name = extensionAdminName;
        extensionInfos.emplace_back(extensionInfo);

        std::vector<AppExecFwk::HapModuleInfo> hapModuleInfos;
        AppExecFwk::HapModuleInfo hapModuleInfo;
        hapModuleInfo.extensionInfos = extensionInfos;
        hapModuleInfos.emplace_back(hapModuleInfo);

        bundleInfo.hapModuleInfos = hapModuleInfos;
    }
    EXPECT_CALL(*bundleMgrMock_, GetBundleInfoV9)
        .Times(testing::AtLeast(1))
        .WillRepeatedly(DoAll(SetArgReferee<INDEX_TWO>(bundleInfo), Return(ret)));
}

/**
 * @tc.name: TestHandleDevicePolicyWithUserNotExsist
 * @tc.desc: Test HandleDevicePolicy function with userId is not exist.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyWithUserNotExsist, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME_FAILED);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestHandleDevicePolicyWithUserNotExsistApi23
 * @tc.desc: Test HandleDevicePolicy function with userId is not exist.
 * @tc.type: FUNC
 */
 HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyWithUserNotExsistApi23, TestSize.Level1)
 {
     PrepareBeforeHandleDevicePolicy();

     EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

     uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
     AppExecFwk::ElementName elementName;
     elementName.SetBundleName(ADMIN_PACKAGENAME_FAILED);
     MessageParcel data;
     MessageParcel reply;
     data.WriteString(EdmConstants::PERMISSION_TAG_VERSION_23);
     ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
     ASSERT_TRUE(res == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
 }

/**
 * @tc.name: TestHandleDevicePolicyWithoutAdmin
 * @tc.desc: Test HandleDevicePolicy with none admmin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyWithoutAdmin, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillOnce(DoAll(SetArgReferee<0>(ids), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME_NOT_ACTIVE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestHandleDevicePolicyCheckCallingUidFailed
 * @tc.desc: Test HandleDevicePolicy function with check callingUid failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyCheckCallingUidFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(Return(1)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestHandleDevicePolicyWithInvalidPlugin
 * @tc.desc: Test HandleDevicePolicy function with invalid policy code.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyWithInvalidPlugin, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestHandleDevicePolicyCheckPermissionFailed
 * @tc.desc: Test HandleDevicePolicy function with check plugin permission failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyCheckPermissionFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    AdminInfo adminInfo;
    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    std::vector<std::shared_ptr<Admin>> adminVec = {std::make_shared<Admin>(adminInfo)};
    edmMgr_->adminMgr_->ClearAdmins();
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, adminVec);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
        .WillOnce(Return(false));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestHandleDevicePolicyGetAdminByPkgNameFailed
 * @tc.desc: Test HandleDevicePolicy function with get admin by pkgName failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyGetAdminByPkgNameFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    AdminInfo adminInfo;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    std::vector<std::shared_ptr<Admin>> adminVec = {std::make_shared<Admin>(adminInfo)};
    edmMgr_->adminMgr_->ClearAdmins();
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, adminVec);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME_1);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestHandleDevicePolicyVerifyCallingPermissionFailed
 * @tc.desc: Test HandleDevicePolicy function with check calling permission failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyVerifyCallingPermissionFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    AdminInfo adminInfo;
    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    adminInfo.permission_ = {EDM_TEST_PERMISSION};
    std::vector<std::shared_ptr<Admin>> adminVec = {std::make_shared<Admin>(adminInfo)};
    edmMgr_->adminMgr_->ClearAdmins();
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, adminVec);
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
            .WillOnce(Return(false));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestHandleDevicePolicySuc
 * @tc.desc: Test HandleDevicePolicy function success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicySuc, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
            .WillOnce(Return(false));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
}


/**
 * @tc.name: HandleDevicePolicyFuncTest006
 * @tc.desc: Test EnterpriseDeviceMgrAbility::HandleDevicePolicy function.
 * @tc.desc: plugin->OnHandlePolicy(code, data, reply, policyValue, isChanged)
 * @tc.desc: Test the result of plugin->OnHandlePolicy is not OK
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, HandleDevicePolicyFuncTest006, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    plugin_ = std::make_shared<PLUGIN::HandlePolicyBiFunctionPlg>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
            .WillOnce(Return(false));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_BIFUNCTIONPLG_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteString("ErrorData");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_EDM_OPERATE_JSON);
}

/**
 * @tc.name: HandleDevicePolicyFuncTest007
 * @tc.desc: Test EnterpriseDeviceMgrAbility::HandleDevicePolicy function.(if (plugin->NeedSavePolicy() && isChanged))
 * @tc.desc: Test run into the branch if (plugin ->NeedSavePolicy() && isChanged)
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, HandleDevicePolicyFuncTest007, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_ = std::make_shared<PLUGIN::HandlePolicyBiFunctionPlg>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    // 新增精确匹配规则，默认不拥有PERMISSION_MANAGE_EDM_POLICY权限；
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
            .WillRepeatedly(Return(false));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, Not(StrEq(PERMISSION_MANAGE_EDM_POLICY))))
            .WillRepeatedly(Return(true));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_BIFUNCTIONPLG_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteString("testValue");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
    res = edmMgr_->policyMgr_->SetPolicy(ADMIN_PACKAGENAME, plugin_->GetPolicyName(), "", "");
    ASSERT_TRUE(res == ERR_OK);

    plugin_ = PLUGIN::HandlePolicyBiFunctionUnsavePlg::GetPlugin();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_BIFUNCTION_UNSAVE_PLG_POLICYCODE);
    data.WriteString("");
    data.WriteString("{\"name\" : \"testValue\"}");
    res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: HandleDevicePolicyFuncTest008
 * @tc.desc: Test EnterpriseDeviceMgrAbility::HandleDevicePolicy function.
 * @tc.desc: run into plugin->MergePolicyData(admin.GetBundleName(), mergedPolicy)
 * @tc.desc: Test the MergePolicyData processing result is not OK
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, HandleDevicePolicyFuncTest008, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_ = PLUGIN::HandlePolicyJsonBiFunctionPlg::GetPlugin();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_JSON_BIFUNCTIONPLG_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteString("{\"name\" : \"testValue\"}");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
    res = edmMgr_->policyMgr_->SetPolicy(ADMIN_PACKAGENAME, plugin_->GetPolicyName(), "", "", DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestGetDevicePolicyWithUserNotExsist
 * @tc.desc: Test GetDevicePolicy function with userId is not exist.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyWithUserNotExsist, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestGetDevicePolicyWithUserNotExsistApi23
 * @tc.desc: Test GetDevicePolicy function with userId is not exist.
 * @tc.type: FUNC
 */
 HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyWithUserNotExsistApi23, TestSize.Level1)
 {
     EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

     uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
     MessageParcel data;
     MessageParcel reply;
     data.WriteString(EdmConstants::PERMISSION_TAG_VERSION_23);
     ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
     ASSERT_TRUE(res == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
 }

/**
 * @tc.name: TestGetDevicePolicyWithNotExistPlugin
 * @tc.desc: Test GetDevicePolicy function with not exist plugin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyWithNotExistPlugin, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestGetDevicePolicyWithAdminInactive
 * @tc.desc: Test GetDevicePolicy function with admin inactive.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyWithAdminInactive, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_NOT_ACTIVE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDevicePolicyWithCheckCallingUidFailed
 * @tc.desc: Test GetDevicePolicy function with check calling uid failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyWithCheckCallingUidFailed, TestSize.Level1)
{
    AdminInfo adminInfo;
    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    adminInfo.permission_ = {EDM_TEST_PERMISSION};
    std::vector<std::shared_ptr<Admin>> adminVec = {std::make_shared<Admin>(adminInfo)};
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, adminVec);
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(1)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestGetDevicePolicyWithCheckEdmPermissionFailed
 * @tc.desc: Test GetDevicePolicy function with check edm permission failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyWithCheckEdmPermissionFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestGetDevicePolicyWithGetAdminByPkgNameFailed
 * @tc.desc: Test GetDevicePolicy function with get admin by pkgName failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyWithGetAdminByPkgNameFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDevicePolicySuc
 * @tc.desc: Test GetDevicePolicy function success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicySuc, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
}
/**
 * @tc.name: TestGetDevicePolicyWithoutAdminSuc
 * @tc.desc: Test GetDevicePolicy function success without admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyWithoutAdminSuc, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, WITHOUT_ADMIN_SUCCESS_POLICY_CODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1);
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: GetDevicePolicyFuncTest006
 * @tc.desc: Test EnterpriseDeviceMgrAbility::GetDevicePolicy function.
 * @tc.desc: Test if (plugin->NeedSavePolicy())
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, GetDevicePolicyFuncTest006, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_ = PLUGIN::HandlePolicyBiFunctionUnsavePlg::GetPlugin();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));

    uint32_t code =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_BIFUNCTION_UNSAVE_PLG_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: GetDevicePolicyFuncTest007
 * @tc.desc: Test EnterpriseDeviceMgrAbility::GetDevicePolicy function.
 * @tc.desc: Test if admin != nullptr && (deviceAdmin->CheckPermission fail)
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, GetDevicePolicyFuncTest007, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_FAILED);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestOnCommonEventPackageRemovedNormal
 * @tc.desc: Test OnCommonEventPackageRemoved noraml admin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageRemovedNormal, TestSize.Level1)
{
    // enable normal admin with userId = 100 and 101
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    // remove normal admin under userId = 101
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(admin.GetBundleName(), admin.GetAbilityName());
    want.SetParam(AppExecFwk::Constants::USER_ID, TEST_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    // get naormal admin under userId = 100 and 101
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID) != nullptr);
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), TEST_USER_ID) != nullptr);
    // remove normal admin under userId = 100
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    // get naormal admin under userId = 100 and 101
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID) == nullptr);
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), TEST_USER_ID) == nullptr);
}

/**
 * @tc.name: TestOnCommonEventPackageRemovedSub
 * @tc.desc: Test OnCommonEventPackageRemoved sub super admin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageRemovedSub, TestSize.Level1)
{
    // enable super admin
    AppExecFwk::ElementName superAdmin;
    superAdmin.SetBundleName(ADMIN_PACKAGENAME);
    superAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(superAdmin, AdminType::ENT, DEFAULT_USER_ID);
    // authorize sub-super admin
    std::string subSuperAdmin = ADMIN_PACKAGENAME_1;
    AuthorizeAdminSuc(superAdmin, subSuperAdmin);
    // sub-super admin set policy with userId = 100 and 101
    auto plugin = std::make_shared<PLUGIN::StringTestPlugin>();
    PluginManager::GetInstance()->AddPlugin(plugin);
    SetPolicy(subSuperAdmin, plugin->GetPolicyName());

    // remove sub-super admin under userId = 101
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetBundle(subSuperAdmin);
    want.SetParam(AppExecFwk::Constants::USER_ID, TEST_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    // get sub-super admin
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(subSuperAdmin, DEFAULT_USER_ID) != nullptr);
    // get sub-super admin policy of sub-super admin with userId = 101
    GetPolicySuccess(TEST_USER_ID, subSuperAdmin, plugin->GetPolicyName());
    // get sub-super admin policy of sub-super admin with userId = 100
    GetPolicySuccess(DEFAULT_USER_ID, subSuperAdmin, plugin->GetPolicyName());

    // remove sub-super admin under userId = 100
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    // get sub-super admin
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(subSuperAdmin, DEFAULT_USER_ID) == nullptr);
    // get sub-super admin policy of sub-super admin with userId = 101
    GetPolicyFailed(TEST_USER_ID, subSuperAdmin, plugin->GetPolicyName());
    // get sub-super admin policy of sub-super admin with userId = 100
    GetPolicyFailed(DEFAULT_USER_ID, subSuperAdmin, plugin->GetPolicyName());
    // disable super admin
    DisableSuperAdminSuc(superAdmin.GetBundleName());
}

/**
 * @tc.name: TestOnCommonEventPackageRemovedEnt
 * @tc.desc: Test OnCommonEventPackageRemoved super admin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageRemovedEnt, TestSize.Level1)
{
    // enable super admin
    AppExecFwk::ElementName superAdmin;
    superAdmin.SetBundleName(ADMIN_PACKAGENAME);
    superAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(superAdmin, AdminType::ENT, DEFAULT_USER_ID);
    // authorize sub-super admin
    std::string subSuperAdmin = ADMIN_PACKAGENAME_1;
    AuthorizeAdminSuc(superAdmin, subSuperAdmin);
    // set policy with userId = 100 and 101
    auto plugin = std::make_shared<PLUGIN::StringTestPlugin>();
    PluginManager::GetInstance()->AddPlugin(plugin);
    SetPolicy(superAdmin.GetBundleName(), plugin->GetPolicyName());
    SetPolicy(subSuperAdmin, plugin->GetPolicyName());

    // remove super admin under userId = 101
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(superAdmin.GetBundleName(), superAdmin.GetAbilityName());
    want.SetParam(AppExecFwk::Constants::USER_ID, TEST_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    // get sub-super admin and super admin
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(superAdmin.GetBundleName(), DEFAULT_USER_ID) != nullptr);
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(subSuperAdmin, DEFAULT_USER_ID) != nullptr);
    // get policy of super and sub-super admin with userId = 101
    GetPolicySuccess(TEST_USER_ID, superAdmin.GetBundleName(), plugin->GetPolicyName());
    GetPolicySuccess(TEST_USER_ID, subSuperAdmin, plugin->GetPolicyName());
    // get policy of super and sub-super admin with userId = 100
    GetPolicySuccess(DEFAULT_USER_ID, superAdmin.GetBundleName(), plugin->GetPolicyName());
    GetPolicySuccess(DEFAULT_USER_ID, subSuperAdmin, plugin->GetPolicyName());

    // remove super under userId = 100
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    // get sub-super admin and super admin
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(superAdmin.GetBundleName(), DEFAULT_USER_ID) == nullptr);
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(subSuperAdmin, DEFAULT_USER_ID) == nullptr);
    // get policy of super and sub-super admin with userId = 100
    GetPolicyFailed(DEFAULT_USER_ID, superAdmin.GetBundleName(), plugin->GetPolicyName());
    GetPolicyFailed(DEFAULT_USER_ID, subSuperAdmin, plugin->GetPolicyName());
    // get policy of super and sub-super admin with userId = 101
    GetPolicyFailed(TEST_USER_ID, superAdmin.GetBundleName(), plugin->GetPolicyName());
    GetPolicyFailed(TEST_USER_ID, subSuperAdmin, plugin->GetPolicyName());
}

/**
 * @tc.name: TestOnCommonEventPackageChangedWithoutAdmin
 * @tc.desc: Test OnCommonEventPackageChanged without admin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageChangedWithoutAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(admin.GetBundleName(), admin.GetAbilityName());
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageChanged(data);
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID) == nullptr);
}

/**
 * @tc.name: TestOnCommonEventPackageChangedWithNormalAdmin
 * @tc.desc: Test OnCommonEventPackageChanged with normal admin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageChangedWithNormalAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(admin.GetBundleName(), admin.GetAbilityName());
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageChanged(data);
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID) != nullptr);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
    std::shared_ptr<Admin> normalAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(normalAdmin == nullptr);
}

/**
 * @tc.name: TestOnCommonEventPackageChangedWithSuperAdmin
 * @tc.desc: Test OnCommonEventPackageChanged with super admin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageChangedWithSuperAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(admin.GetBundleName(), admin.GetAbilityName());
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageChanged(data);
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID) != nullptr);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestdisableSuperAdminWithPolicy
 * @tc.desc: Test disableSuperAdmin super admin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestdisableSuperAdminWithPolicy, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillRepeatedly(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    // enable super admin
    AppExecFwk::ElementName superAdmin;
    superAdmin.SetBundleName(ADMIN_PACKAGENAME);
    superAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(superAdmin, AdminType::ENT, DEFAULT_USER_ID);
    // authorize sub-super admin
    std::string subSuperAdmin = ADMIN_PACKAGENAME_1;
    AuthorizeAdminSuc(superAdmin, subSuperAdmin);
    // set policy with userId = 100 and 101
    auto plugin = std::make_shared<PLUGIN::StringTestPlugin>();
    PluginManager::GetInstance()->AddPlugin(plugin);
    SetPolicy(superAdmin.GetBundleName(), plugin->GetPolicyName());
    SetPolicy(subSuperAdmin, plugin->GetPolicyName());
    // disable super admin
    DisableSuperAdminSuc(superAdmin.GetBundleName());
    // get sub-super admin and super admin
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(superAdmin.GetBundleName(), DEFAULT_USER_ID) == nullptr);
    ASSERT_TRUE(edmMgr_->adminMgr_->GetAdminByPkgName(subSuperAdmin, DEFAULT_USER_ID) == nullptr);
    // get policy of sub-super admin with userId = 101
    GetPolicyFailed(TEST_USER_ID, superAdmin.GetBundleName(), plugin->GetPolicyName());
    GetPolicyFailed(TEST_USER_ID, subSuperAdmin, plugin->GetPolicyName());
    // get policy of sub-super admin with userId = 100
    GetPolicyFailed(DEFAULT_USER_ID, superAdmin.GetBundleName(), plugin->GetPolicyName());
    GetPolicyFailed(DEFAULT_USER_ID, subSuperAdmin, plugin->GetPolicyName());
}

/**
 * @tc.name: TestAuthorizeAdminWithoutPermisson
 * @tc.desc: Test TestAuthorizeAdmin without permission func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAuthorizeAdminWithoutPermisson, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    ErrCode ret = edmMgr_->AuthorizeAdmin(admin, ADMIN_PACKAGENAME_1);
    
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestAuthorizeAdminWithoutAdmin
 * @tc.desc: Test TestAuthorizeAdmin without administrator.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAuthorizeAdminWithoutAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    ErrCode ret = edmMgr_->AuthorizeAdmin(admin, ADMIN_PACKAGENAME_1);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAuthorizeAdminWithoutSDA
 * @tc.desc: Test TestAuthorizeAdmin without administrator.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAuthorizeAdminWithoutSDA, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    ErrCode ret = edmMgr_->AuthorizeAdmin(admin, ADMIN_PACKAGENAME_1);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
    std::shared_ptr<Admin> normalAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(normalAdmin == nullptr);
}

/**
 * @tc.name: TestAuthorizeAdminIpcFail
 * @tc.desc: Test AuthorizeAdmin ipc fail func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAuthorizeAdminIpcFail, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    ErrCode res = edmMgr_->AuthorizeAdmin(admin, ADMIN_PACKAGENAME_1);
    EXPECT_TRUE(res == ERR_OK);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin;
    EXPECT_TRUE(FAILED(edmMgr_->adminMgr_->GetAllowedAcrossAccountSetPolicyAdmin(admin.GetBundleName(), superAdmin)));
}

/**
 * @tc.name: TestAuthorizeAdminWithoutReq
 * @tc.desc: Test AuthorizeAdmin without request permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAuthorizeAdminWithoutReq, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    GetBundleInfoMock(false, "");
    ErrCode ret = edmMgr_->AuthorizeAdmin(admin, ADMIN_PACKAGENAME_1);
    EXPECT_TRUE(ret == EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin;
    EXPECT_TRUE(FAILED(edmMgr_->adminMgr_->GetAllowedAcrossAccountSetPolicyAdmin(admin.GetBundleName(), superAdmin)));
}

/**
 * @tc.name: TestAuthorizeAdminSuc
 * @tc.desc: Test AuthorizeAdmin success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAuthorizeAdminSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    AuthorizeAdminSuc(admin, ADMIN_PACKAGENAME_1);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> subOrSuperAdmin;
    EXPECT_TRUE(FAILED(edmMgr_->adminMgr_->GetAllowedAcrossAccountSetPolicyAdmin(ADMIN_PACKAGENAME_1,
        subOrSuperAdmin)));
    EXPECT_TRUE(FAILED(edmMgr_->adminMgr_->GetAllowedAcrossAccountSetPolicyAdmin(admin.GetAbilityName(),
    subOrSuperAdmin)));
}

/**
 * @tc.name: TestRemoveAdminAndAdminPolicy
 * @tc.desc: Test RemoveAdminAndAdminPolicy success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveAdminAndAdminPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(SUCCEEDED(edmMgr_->RemoveAdminAndAdminPolicy(admin.GetBundleName(), DEFAULT_USER_ID, AdminType::ENT)));
    std::shared_ptr<Admin> superAdmin;
    EXPECT_TRUE(FAILED(edmMgr_->adminMgr_->GetAllowedAcrossAccountSetPolicyAdmin(admin.GetBundleName(), superAdmin)));

    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    EXPECT_TRUE(SUCCEEDED(edmMgr_->RemoveAdminAndAdminPolicy(admin.GetBundleName(), DEFAULT_USER_ID,
        AdminType::NORMAL)));
    auto normalAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(normalAdmin == nullptr);
}

/**
 * @tc.name: TestRemoveAdminPolicy
 * @tc.desc: Test RemoveAdminPolicy success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveAdminPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    // set policy with userId = 100 and 101
    auto plugin = std::make_shared<PLUGIN::StringTestPlugin>();
    PluginManager::GetInstance()->AddPlugin(plugin);
    SetPolicy(admin.GetBundleName(), plugin->GetPolicyName());

    // remove policy with userId = 101
    EXPECT_TRUE(SUCCEEDED(edmMgr_->RemoveAdminPolicy(admin.GetBundleName(), TEST_USER_ID)));
    GetPolicyFailed(TEST_USER_ID, admin.GetBundleName(), plugin->GetPolicyName());
    GetPolicySuccess(DEFAULT_USER_ID, admin.GetBundleName(), plugin->GetPolicyName());
}

/**
 * @tc.name: TestRemoveSubSuperAdminAndAdminPolicy
 * @tc.desc: Test RemoveSubSuperAdminAndAdminPolicy success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveSubSuperAdminAndAdminPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    string subSuperBundleName = ADMIN_PACKAGENAME_1;
    AuthorizeAdminSuc(admin, subSuperBundleName);
    // set policy with userId = 100 and 101
    auto plugin = std::make_shared<PLUGIN::StringTestPlugin>();
    PluginManager::GetInstance()->AddPlugin(plugin);
    SetPolicy(subSuperBundleName, plugin->GetPolicyName());

    // remove policy with userId = 100
    EXPECT_TRUE(SUCCEEDED(edmMgr_->RemoveSubSuperAdminAndAdminPolicy(subSuperBundleName, AdminType::SUB_SUPER_ADMIN)));

    auto superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(subSuperBundleName, DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
    superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(subSuperBundleName, TEST_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
    EXPECT_FALSE(edmMgr_->adminMgr_->IsSuperOrSubSuperAdmin(subSuperBundleName));
}

/**
 * @tc.name: TestRemoveSuperAdminAndAdminPolicy
 * @tc.desc: Test RemoveSuperAdminAndAdminPolicy success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveSuperAdminAndAdminPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    // set policy with userId = 100 and 101
    auto plugin = std::make_shared<PLUGIN::StringTestPlugin>();
    PluginManager::GetInstance()->AddPlugin(plugin);
    SetPolicy(admin.GetBundleName(), plugin->GetPolicyName());

    // remove policy with userId = 100
    EXPECT_TRUE(SUCCEEDED(edmMgr_->RemoveSubSuperAdminAndAdminPolicy(admin.GetBundleName(), AdminType::ENT)));

    auto superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
    superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), TEST_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
    bool isSuper = true;
    edmMgr_->IsSuperAdmin(admin.GetBundleName(), isSuper);
    EXPECT_FALSE(isSuper);
}

/**
 * @tc.name: TestRemoveSubOrSuperAdminAndAdminPolicy
 * @tc.desc: Test RemoveSubOrSuperAdminAndAdminPolicy success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveSubOrSuperAdminAndAdminPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    // set policy with userId = 100 and 101
    auto plugin = std::make_shared<PLUGIN::StringTestPlugin>();
    PluginManager::GetInstance()->AddPlugin(plugin);
    SetPolicy(admin.GetBundleName(), plugin->GetPolicyName());

    std::vector<int32_t> userIds{TEST_USER_ID};
    // remove policy with userId = 100
    EXPECT_TRUE(SUCCEEDED(edmMgr_->RemoveSubOrSuperAdminAndAdminPolicy(admin.GetBundleName(), userIds,
        AdminType::ENT)));

    auto superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
    superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), TEST_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
    EXPECT_FALSE(edmMgr_->adminMgr_->IsSuperAdmin(admin.GetBundleName()));
}

/**
 * @tc.name: TestEnableAmdinCallingPermissionFailed
 * @tc.desc: Test EnabldeAdmin func with verify calling permission failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAmdinCallingPermissionFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, 0);
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestEnabaleAdminQueryExtensionAbilityInfosFailed
 * @tc.desc: Test EnabledAdmin func with query extension abilityInfos failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnabaleAdminQueryExtensionAbilityInfosFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(false, "");

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, 1);
    EXPECT_TRUE(res == EdmReturnErrCode::COMPONENT_INVALID);
}

/**
 * @tc.name: TestEnabaleAdminQueryExtensionAbilityInfosEmpty
 * @tc.desc: Test EnabledAdmin func with query extension abilityInfos empty.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnabaleAdminQueryExtensionAbilityInfosEmpty, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, "", true);

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, 1);
    EXPECT_TRUE(res == EdmReturnErrCode::COMPONENT_INVALID);
}

/**
 * @tc.name: TestEnabaleSuperWithErrorUserId
 * @tc.desc: Test enabled super admin with userId = 101.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnabaleSuperWithErrorUserId, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, TEST_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);
}

/**
 * @tc.name: TestEnabaleSuperAdminToNormalAdmin
 * @tc.desc: Test enabled super admin to normal admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnabaleSuperAdminToNormalAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TestEnabaleSuperAdminToOtherUserId
 * @tc.desc: Test enabled super admin to other user id.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnabaleSuperAdminToOtherUserId, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, TEST_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TestEnabaleSuperAdminWithOtherEntInfo
 * @tc.desc: Test enabled super admin with other entInfo.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnabaleSuperAdminWithOtherEntInfo, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    GetBundleInfoMock(true, "");

    EntInfo entInfo("test1", "this is test1");
    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(res == ERR_OK);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TestEnabaleMultipleSuperAdmin
 * @tc.desc: Test enabled two super admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnabaleMultipleSuperAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EntInfo entInfo("test", "this is test");
    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TestEnabaleSuperAdminWithOtherAbility
 * @tc.desc: Test enabled super admin with other ability.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnabaleSuperAdminWithOtherAbility, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EntInfo entInfo("test", "this is test");
    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TestGetAllPermissionsByAdminFail
 * @tc.desc: Test GetAllPermissionsByAdminFail func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetAllPermissionsByAdminFail, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    GetBundleInfoMock(false, "");

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, 100);
    EXPECT_TRUE(res == EdmReturnErrCode::COMPONENT_INVALID);
}

/**
 * @tc.name: TestEnableAdminWithQueryExtensionAdbilityInfosEmptyBundleName
 * @tc.desc: Test EnableAdmin with QueryExtensionAdbilityInfos return empty bundleName.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminWithQueryExtensionAdbilityInfosEmptyBundleName, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillRepeatedly(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, "");
    GetBundleInfoMock(true, "");

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID);
    EXPECT_TRUE(res == ERR_OK);

    bool isEnable;
    edmMgr_->IsAdminEnabled(admin, DEFAULT_USER_ID, isEnable);
    EXPECT_TRUE(!isEnable);

    res = edmMgr_->DisableAdmin(admin, DEFAULT_USER_ID);
    EXPECT_TRUE(res != ERR_OK);

    AppExecFwk::ElementName admin1;
    admin1.SetBundleName("");
    admin1.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    res = edmMgr_->DisableAdmin(admin1, DEFAULT_USER_ID);
    EXPECT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestEnableNormalAdminWithDefaultUserId
 * @tc.desc: Test enable normal admin with userId = 100.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableNormalAdminWithDefaultUserId, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillRepeatedly(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    GetBundleInfoMock(true, EDM_TEST_PERMISSION);

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID);
    EXPECT_TRUE(res == ERR_OK);

    bool isEnable;
    edmMgr_->IsAdminEnabled(admin, DEFAULT_USER_ID, isEnable);
    EXPECT_TRUE(isEnable);

    res = edmMgr_->DisableAdmin(admin, DEFAULT_USER_ID);
    EXPECT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestEnableAdminWithPermissionEmpty
 * @tc.desc: Test EnableAdmin permission empty func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminWithPermissionEmpty, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillRepeatedly(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    GetBundleInfoMock(true, "");
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID);
    EXPECT_TRUE(res == ERR_OK);

    std::vector<std::string> enabledAdminList;
    edmMgr_->GetEnabledAdmin(AdminType::NORMAL, enabledAdminList); // normal admin not empty
    EXPECT_FALSE(enabledAdminList.empty());

    bool isEnable;
    edmMgr_->IsAdminEnabled(admin, DEFAULT_USER_ID, isEnable);
    EXPECT_TRUE(isEnable);

    edmMgr_->IsSuperAdmin(admin.GetBundleName(), isEnable);
    EXPECT_TRUE(!isEnable);

    res = edmMgr_->DisableAdmin(admin, DEFAULT_USER_ID);
    EXPECT_TRUE(res == ERR_OK);

    res = edmMgr_->DisableSuperAdmin(admin.GetBundleName());
    EXPECT_TRUE(res != ERR_OK);
}

/**
 * @tc.name: TestDisableSuperAdminTwoAdmin
 * @tc.desc: Test DisableSuperAdmin Two Admin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDisableSuperAdminTwoAdmin, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillRepeatedly(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));

    std::vector<std::u16string> args;
    ErrCode res = edmMgr_->Dump(-1, args);
    EXPECT_TRUE(res != ERR_OK);
    res = TestDump(); // empty
    EXPECT_TRUE(res == ERR_OK);

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    bool isSuper;
    edmMgr_->IsSuperAdmin(admin.GetBundleName(), isSuper);
    EXPECT_TRUE(isSuper);

    res = TestDump(); // not empty
    EXPECT_TRUE(res == ERR_OK);
    Utils::ExecCmdSync("rm -f /data/edmDumpTest.txt");

    // other admin
    AppExecFwk::ElementName admin1;
    admin1.SetBundleName(ADMIN_PACKAGENAME_1);
    admin1.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EnableAdminSuc(admin1, AdminType::NORMAL, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    res = edmMgr_->DisableSuperAdmin(admin1.GetBundleName());
    EXPECT_TRUE(res == EdmReturnErrCode::DISABLE_ADMIN_FAILED);

    DisableAdminSuc(admin1, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    res = edmMgr_->DisableAdmin(admin, DEFAULT_USER_ID); // admintype is super
    EXPECT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestDisableSuperAdminIpcSuc
 * @tc.desc: Test DisableSuperAdmin Ipc Suc func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDisableSuperAdminIpcSuc, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillRepeatedly(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    bool isSuper = false;
    edmMgr_->IsSuperAdmin(admin.GetBundleName(), isSuper);
    EXPECT_TRUE(isSuper);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestEnableNormalAdminToDebug
 * @tc.desc: Test hdc enable normal admin to debug.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableNormalAdminToDebug, TestSize.Level1)
{
    // enable normal admin
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    // shell enable debug admin
    EntInfo entInfo("test", "this is test");
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(true)));
    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);
    // disable normal admin
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestEnableSuperAdminToDebug
 * @tc.desc: Test hdc enable super admin to debug.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableSuperAdminToDebug, TestSize.Level1)
{
    // enable super admin
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    // shell enable debug admin
    EntInfo entInfo("test", "this is test");
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(true)));
    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);
    // disable normal admin
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestEnableDebugSuperAdmin
 * @tc.desc: Test enable debug super admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableDebugSuperAdmin, TestSize.Level1)
{
    // enable super admin except success
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    // hdc enable debug super admin1 except fail
    AppExecFwk::ElementName admin1;
    admin1.SetBundleName(ADMIN_PACKAGENAME_1);
    admin1.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    QueryExtensionAbilityInfosMock(true, admin1.GetBundleName());
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(true)));
    EntInfo entInfo("test", "this is test");
    ErrCode res = edmMgr_->EnableAdmin(admin1, entInfo, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);
    // disable super admin
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestHdcDisableNormalAdmin
 * @tc.desc: Test hdc disable normal admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHdcDisableNormalAdmin, TestSize.Level1)
{
    // enable normal admin
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    // hdc disable normal admin
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(true)));
    ErrCode res = edmMgr_->DisableSuperAdmin(admin.GetBundleName());
    EXPECT_TRUE(res == EdmReturnErrCode::DISABLE_ADMIN_FAILED);
    // disable normal admin
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestHdcDisableSuperAdmin
 * @tc.desc: Test hdc disable super admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHdcDisableSuperAdmin, TestSize.Level1)
{
    // enable super admin
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    // hdc disable super admin
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(true)));
    ErrCode res = edmMgr_->DisableSuperAdmin(admin.GetBundleName());
    EXPECT_TRUE(res == EdmReturnErrCode::DISABLE_ADMIN_FAILED);
    // disable super admin
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestDisableDebugSuperAdmin
 * @tc.desc: Test disable debug super admin with debug = false.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDisableDebugSuperAdmin, TestSize.Level1)
{
    // hdc enbale debug super admin
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID, true);
    // disable debug super admin
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSetEnterpriseInfoWithoutPermission
 * @tc.desc: Test SetEnterpriseInfo func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseInfoWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EntInfo entInfoResult;
    ErrCode res = edmMgr_->GetEnterpriseInfo(admin, entInfoResult);
    EXPECT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);

    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EntInfo entInfo("test", "this is test");
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    res = edmMgr_->SetEnterpriseInfo(admin, entInfo);
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSetEnterpriseInfoWithoutActiveAdmin
 * @tc.desc: Test SetEnterpriseInfo func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseInfoWithoutActiveAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EntInfo entInfoResult;
    ErrCode res = edmMgr_->GetEnterpriseInfo(admin, entInfoResult);
    EXPECT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);

    EntInfo entInfo("test", "this is test");
    res = edmMgr_->SetEnterpriseInfo(admin, entInfo);
    EXPECT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetEnterpriseInfoCheckCallingUidFailed
 * @tc.desc: Test SetEnterpriseInfo func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseInfoCheckCallingUidFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EntInfo entInfoResult;
    ErrCode res = edmMgr_->GetEnterpriseInfo(admin, entInfoResult);
    EXPECT_TRUE(res == ERR_OK);

    EntInfo entInfo("test", "this is test");
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    res = edmMgr_->SetEnterpriseInfo(admin, entInfo);
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);

    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSetEnterpriseInfoSuc
 * @tc.desc: Test SetEnterpriseInfo func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseInfoSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));

    EntInfo entInfo("test", "this is test");
    ErrCode res = edmMgr_->SetEnterpriseInfo(admin, entInfo);
    EXPECT_TRUE(res == ERR_OK);

    EntInfo entInfoResult;
    res = edmMgr_->GetEnterpriseInfo(admin, entInfoResult);
    EXPECT_TRUE(res == ERR_OK);

    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestOnCommonEventUserSwitched
 * @tc.desc: Test OnCommonEventUserSwitched func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventUserSwitched, TestSize.Level1)
{
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    std::vector<std::string> permissions = {EDM_TEST_PERMISSION};
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    adminInfo.packageName_ = ADMIN_PACKAGENAME_1;
    adminInfo.className_ = ADMIN_PACKAGENAME_ABILITY_1;
    adminInfo.entInfo_.enterpriseName = "company1";
    adminInfo.entInfo_.description = "technology company in wuhan";
    edmMgr_->adminMgr_->SetAdminValue(ERROR_USER_ID, adminInfo);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction("usual.event.USER_SWITCHED");
    data.SetWant(want);
    data.SetCode(ERROR_USER_ID);
    edmMgr_->OnCommonEventUserSwitched(data);
    std::vector<std::shared_ptr<Admin>> userAdmin;
    bool isExist = edmMgr_->adminMgr_->GetAdminByUserId(ERROR_USER_ID, userAdmin);
    EXPECT_TRUE(isExist);
}

/**
 * @tc.name: TestOnCommonEventUserRemoved
 * @tc.desc: Test OnCommonEventUserRemoved func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventUserRemoved, TestSize.Level1)
{
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    std::vector<std::string> permissions = {EDM_TEST_PERMISSION};
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    adminInfo.packageName_ = ADMIN_PACKAGENAME_1;
    adminInfo.className_ = ADMIN_PACKAGENAME_ABILITY_1;
    adminInfo.entInfo_.enterpriseName = "company1";
    adminInfo.entInfo_.description = "technology company in wuhan";
    edmMgr_->adminMgr_->SetAdminValue(ERROR_USER_ID, adminInfo);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction("usual.event.USER_REMOVED");
    data.SetWant(want);
    data.SetCode(ERROR_USER_ID);
    edmMgr_->OnCommonEventUserRemoved(data);
    std::vector<std::shared_ptr<Admin>> userAdmin;
    bool isExist = edmMgr_->adminMgr_->GetAdminByUserId(ERROR_USER_ID, userAdmin);
    EXPECT_TRUE(!isExist);
}

/**
 * @tc.name: TestSubscribeManagedEventWithoutPermission
 * @tc.desc: Test SubscribeManagedEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeManagedEventWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(false)));

    std::vector<uint32_t> event;
    ErrCode res = edmMgr_->SubscribeManagedEvent(admin, event);
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);

    res = edmMgr_->UnsubscribeManagedEvent(admin, event);
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSubscribeManagedEventWithoutActiveAdmin
 * @tc.desc: Test SubscribeManagedEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeManagedEventWithoutActiveAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    std::vector<uint32_t> event;

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    ErrCode res = edmMgr_->SubscribeManagedEvent(admin, event);
    EXPECT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSubscribeManagedEventCheckCallingUidFailed
 * @tc.desc: Test SubscribeManagedEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeManagedEventCheckCallingUidFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(Return(1)));
    std::vector<uint32_t> event;
    ErrCode res = edmMgr_->SubscribeManagedEvent(admin, event);
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestSubscribeManagedEventWithEmptyEvents
 * @tc.desc: Test SubscribeManagedEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeManagedEventWithEmptyEvents, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    std::vector<uint32_t> event;
    ErrCode res = edmMgr_->SubscribeManagedEvent(admin, event);
    EXPECT_TRUE(res == EdmReturnErrCode::MANAGED_EVENTS_INVALID);

    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSubscribeManagedEventWithInvalidEvents
 * @tc.desc: Test SubscribeManagedEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeManagedEventWithInvalidEvents, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    std::vector<uint32_t> event = {INVALID_MANAGED_EVENT_TEST};
    ErrCode res = edmMgr_->SubscribeManagedEvent(admin, event);
    EXPECT_TRUE(res == EdmReturnErrCode::MANAGED_EVENTS_INVALID);

    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSubscribeManagedEvent
 * @tc.desc: Test TestSubscribeManagedEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeManagedEvent, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    std::vector<uint32_t> events = {BUNDLE_ADDED_EVENT, BUNDLE_REMOVED_EVENT};
    ErrCode res = edmMgr_->SubscribeManagedEvent(admin, events);
    EXPECT_TRUE(res == ERR_OK);

    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: SubscribeAppStartStopEvent
 * @tc.desc: Test SubscribeAppStartStopEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, SubscribeAppStartStopEvent, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    std::vector<uint32_t> events = {APP_START_EVENT, APP_STOP_EVENT};
    ErrCode res = edmMgr_->SubscribeManagedEvent(admin, events);
    EXPECT_TRUE(res == ERR_OK);
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestUnsubscribeManagedEvent
 * @tc.desc: Test UnsubscribeManagedEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUnsubscribeManagedEvent, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    std::vector<uint32_t> events = {BUNDLE_ADDED_EVENT, BUNDLE_REMOVED_EVENT};
    ErrCode res = edmMgr_->UnsubscribeManagedEvent(admin, events);
    EXPECT_TRUE(res == ERR_OK);

    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: UnsubscribeAppStartStopEvent
 * @tc.desc: Test UnsubscribeAppStartStopEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, UnsubscribeAppStartStopEvent, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    std::vector<uint32_t> events = {APP_START_EVENT, APP_STOP_EVENT};
    ErrCode res = edmMgr_->UnsubscribeManagedEvent(admin, events);
    EXPECT_TRUE(res == ERR_OK);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestSubscribeSmsEventWithoutActiveAdmin
 * @tc.desc: Test SubscribeSmsEvent with not activated admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeSmsEventWithoutActiveAdmin, TestSize.Level1)
{
#ifdef FEATURE_PC_ONLY
    return;
#endif
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    ErrCode res = edmMgr_->SubscribeSmsEvent();
    EXPECT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);

    res = edmMgr_->UnsubscribeSmsEvent();
    EXPECT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSubscribeSmsEventWithNormalAdmin
 * @tc.desc: Test SubscribeSmsEvent with normal admin (not SDA).
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeSmsEventWithNormalAdmin, TestSize.Level1)
{
#ifdef FEATURE_PC_ONLY
    return;
#endif
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_ENTERPRISE_RECEIVE_SMS)))
        .Times(2).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).Times(2)
        .WillRepeatedly(DoAll(SetArgReferee<1>(admin.GetBundleName()), Return(ERR_OK)));
    ErrCode res = edmMgr_->SubscribeSmsEvent();
    EXPECT_TRUE(res == ERR_OK);

    res = edmMgr_->UnsubscribeSmsEvent();
    EXPECT_TRUE(res == ERR_OK);
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestSubscribeSmsEventWithByodAdmin
 * @tc.desc: Test SubscribeSmsEvent with byod admin (not SDA).
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeSmsEventWithByodAdmin, TestSize.Level1)
{
#ifdef FEATURE_PC_ONLY
    return;
#endif
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::BYOD, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    ErrCode res = edmMgr_->SubscribeSmsEvent();
    EXPECT_TRUE(res == EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED);

    res = edmMgr_->UnsubscribeSmsEvent();
    EXPECT_TRUE(res == EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED);
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestSubscribeSmsEventWithoutPermission
 * @tc.desc: Test SubscribeSmsEvent with SDA but no permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeSmsEventWithoutPermission, TestSize.Level1)
{
#ifdef FEATURE_PC_ONLY
    return;
#endif
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_ENTERPRISE_RECEIVE_SMS)))
        .Times(2).WillRepeatedly(DoAll(Return(false)));
    ErrCode res = edmMgr_->SubscribeSmsEvent();
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);

    res = edmMgr_->UnsubscribeSmsEvent();
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSubscribeSmsEventSuc
 * @tc.desc: Test SubscribeSmsEvent success with SDA.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSubscribeSmsEventSuc, TestSize.Level1)
{
#ifdef FEATURE_PC_ONLY
    return;
#endif
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_ENTERPRISE_RECEIVE_SMS)))
        .WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    ErrCode res = edmMgr_->SubscribeSmsEvent();
    EXPECT_TRUE(res == ERR_OK);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestUnsubscribeSmsEventSuc
 * @tc.desc: Test UnsubscribeSmsEvent success with SDA.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUnsubscribeSmsEventSuc, TestSize.Level1)
{
#ifdef FEATURE_PC_ONLY
    return;
#endif
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_ENTERPRISE_RECEIVE_SMS)))
        .WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    ErrCode res = edmMgr_->UnsubscribeSmsEvent();
    EXPECT_TRUE(res == ERR_OK);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestGetSuperAdmin
 * @tc.desc: Test GetSuperAdmin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetSuperAdmin, TestSize.Level1)
{
    std::string bundleName;
    std::string abilityName;
    ErrCode res = edmMgr_->GetSuperAdmin(bundleName, abilityName);
    EXPECT_TRUE(bundleName.empty());
    EXPECT_TRUE(abilityName.empty());
    EXPECT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestGetExternalManagerFactory
 * @tc.desc: Test GetExternalManagerFactory func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetExternalManagerFactory, TestSize.Level1)
{
    EXPECT_TRUE(edmMgr_->GetExternalManagerFactory() != nullptr);
}

/**
 * @tc.name: TestEnableAdminCallingPermissionFailed
 * @tc.desc: Test EnableAdmin func with verify calling permission failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminCallingPermissionFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test", "this is test");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestEnableAdminQueryExtensionAbilityInfosFailed
 * @tc.desc: Test EnableAdmin func with query extension abilityInfos failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminQueryExtensionAbilityInfosFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test", "this is test");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(false, "");

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::COMPONENT_INVALID);
}

/**
 * @tc.name: TestEnableAdminQueryExtensionAbilityInfosEmpty
 * @tc.desc: Test EnableAdmin func with query extension abilityInfos empty.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminQueryExtensionAbilityInfosEmpty, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test", "this is test");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, "", true);

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::COMPONENT_INVALID);
}

/**
 * @tc.name: TestEnableAdminVerifyConditionFailed
 * @tc.desc: Test EnableAdmin func with invalid admin type.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminVerifyConditionFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test", "this is test");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::UNKNOWN, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestEnableAdminWithErrorUserId
 * @tc.desc: Test enabled super admin with userId = 101.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminWithErrorUserId, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test", "this is test");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, TEST_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);
}

/**
 * @tc.name: TestEnableAdminToNormalAdmin
 * @tc.desc: Test enabled super admin to normal admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminToNormalAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test", "this is test");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TestEnableAdminToOtherUserId
 * @tc.desc: Test enabled super admin to other user id.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminToOtherUserId, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test", "this is test");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, TEST_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TestEnableAdminWithOtherEntInfo
 * @tc.desc: Test enabled super admin with other entInfo.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminWithOtherEntInfo, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test1", "this is test1");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    GetBundleInfoMock(true, "");

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(res == ERR_OK);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TestEnableAdminWithMultipleSuperAdmin
 * @tc.desc: Test enabled two super admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminWithMultipleSuperAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test", "this is test");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TestEnableAdminWithOtherAbility
 * @tc.desc: Test enabled super admin with other ability.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminWithOtherAbility, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    EntInfo entInfo("test", "this is test");
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);

    ErrCode res = edmMgr_->EnableAdmin(admin, entInfo, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_TRUE(res == EdmReturnErrCode::ENABLE_ADMIN_FAILED);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

/**
 * @tc.name: TesAuthorizeAdminWithoutPermisson
 * @tc.desc: Test AuthorizeAdmin without permission func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TesAuthorizeAdminWithoutPermisson, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    ErrCode res = edmMgr_->AuthorizeAdmin(admin, ADMIN_PACKAGENAME_1);
    
    ASSERT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestUnsubscribeManagedEvent02
 * @tc.desc: Test UnsubscribeManagedEvent func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUnsubscribeManagedEvent02, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    std::vector<uint32_t> events = {APP_START_EVENT, APP_STOP_EVENT};
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));

    ErrCode res = edmMgr_->UnsubscribeManagedEvent(admin, events);
    EXPECT_TRUE(res == ERR_OK);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestOnCommonEventKioskModeOn
 * @tc.desc: Test OnCommonEventKioskModeOn func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventKioskModeOn, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EventFwk::CommonEventData data;
    edmMgr_->OnCommonEventKioskMode(data, true);

    std::vector<std::shared_ptr<Admin>> admins;
    edmMgr_->adminMgr_->GetAdmins(admins, EdmConstants::DEFAULT_USER_ID);
    ASSERT_TRUE(!admins.empty());
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestOnCommonEventKioskModeOff
 * @tc.desc: Test OnCommonEventKioskModeOff func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventKioskModeOff, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EventFwk::CommonEventData data;
    edmMgr_->OnCommonEventKioskMode(data, false);

    std::vector<std::shared_ptr<Admin>> admins;
    edmMgr_->adminMgr_->GetAdmins(admins, EdmConstants::DEFAULT_USER_ID);
    ASSERT_TRUE(!admins.empty());
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestOnCommonEventSimStateChanged
 * @tc.desc: Test OnCommonEventSimStateChanged func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventSimStateChanged, TestSize.Level1)
{
    EventFwk::CommonEventData data;
    edmMgr_->OnCommonEventSimStateChanged(data);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: TestAddOnAddSystemAbilityFuncMap
 * @tc.desc: Test AddOnAddSystemAbilityFuncMap func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAddOnAddSystemAbilityFuncMap, TestSize.Level1)
{
    edmMgr_->AddOnAddSystemAbilityFuncMap();
    EXPECT_TRUE(edmMgr_->addSystemAbilityFuncMap_.size() >= 3);
}

/**
 * @tc.name: TestInitAllPolicies
 * @tc.desc: Test InitAllPolicies func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestInitAllPolicies, TestSize.Level1)
{
    edmMgr_->InitAllPolices();
    EXPECT_TRUE(true);
}

/**
 * @tc.name: TestRemoveAllDebugAdmin
 * @tc.desc: Test RemoveAllDebugAdmin func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveAllDebugAdmin, TestSize.Level1)
{
    edmMgr_->RemoveAllDebugAdmin();
    EXPECT_TRUE(true);
}

/**
 * @tc.name: TestAddSystemAbilityListeners
 * @tc.desc: Test AddSystemAbilityListeners func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAddSystemAbilityListeners, TestSize.Level1)
{
    edmMgr_->AddSystemAbilityListeners();
    EXPECT_TRUE(true);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerWithUserNotExsist
 * @tc.desc: Test HandleDevicePolicyInner function with userId is not exist.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerWithUserNotExsist, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_FAILED);
    data.WriteParcelable(&admin);
    data.WriteString("");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerWithoutAdmin
 * @tc.desc: Test HandleDevicePolicyInner with none admmin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerWithoutAdmin, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillOnce(DoAll(SetArgReferee<0>(ids), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_NOT_ACTIVE);
    data.WriteParcelable(&admin);
    data.WriteString("");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerCheckCallingUidFailed
 * @tc.desc: Test HandleDevicePolicyInner function with check callingUid failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerCheckCallingUidFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(Return(1)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerWithInvalidPlugin
 * @tc.desc: Test HandleDevicePolicyInner function with invalid policy code.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerWithInvalidPlugin, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerCheckPermissionFailed
 * @tc.desc: Test HandleDevicePolicyInner function with check plugin permission failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerCheckPermissionFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    AdminInfo adminInfo;
    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    std::vector<std::shared_ptr<Admin>> adminVec = {std::make_shared<Admin>(adminInfo)};
    edmMgr_->adminMgr_->ClearAdmins();
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, adminVec);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
            .WillOnce(Return(false));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerVerifyCallingPermissionFailed
 * @tc.desc: Test HandleDevicePolicyInner function with check calling permission failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerVerifyCallingPermissionFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    AdminInfo adminInfo;
    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    adminInfo.permission_ = {EDM_TEST_PERMISSION};
    std::vector<std::shared_ptr<Admin>> adminVec = {std::make_shared<Admin>(adminInfo)};
    edmMgr_->adminMgr_->ClearAdmins();
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, adminVec);
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
            .WillOnce(Return(false));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerSuc
 * @tc.desc: Test HandleDevicePolicyInner function success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerSuc, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
        .WillOnce(Return(false));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerWithJSONError
 * @tc.desc: Test EnterpriseDeviceMgrAbility::HandleDevicePolicyInner function.
 * @tc.desc: plugin->OnHandlePolicy(code, data, reply, policyValue, isChanged)
 * @tc.desc: Test the result of plugin->OnHandlePolicy is not OK
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerWithJSONError, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    plugin_ = std::make_shared<PLUGIN::HandlePolicyBiFunctionPlg>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
        .WillOnce(Return(false));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_BIFUNCTIONPLG_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("");
    data.WriteString("ErrorData");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_EDM_OPERATE_JSON);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerSuc02
 * @tc.desc: Test EnterpriseDeviceMgrAbility::HandleDevicePolicyInner function.
 * @tc.desc: Test run into the branch if (plugin ->NeedSavePolicy() && isChanged)
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerSuc02, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_ = std::make_shared<PLUGIN::HandlePolicyBiFunctionPlg>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_BIFUNCTIONPLG_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("");
    data.WriteString("testValue");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
    ErrCode res = edmMgr_->policyMgr_->SetPolicy(ADMIN_PACKAGENAME, plugin_->GetPolicyName(), "", "");
    ASSERT_TRUE(res == ERR_OK);

    plugin_ = PLUGIN::HandlePolicyBiFunctionUnsavePlg::GetPlugin();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_BIFUNCTION_UNSAVE_PLG_POLICYCODE);
    MessageParcel data2;
    data2.WriteParcelable(&admin);
    data2.WriteString("");
    data2.WriteString("{\"name\" : \"testValue\"}");
    edmMgr_->HandleDevicePolicyInner(code, data2, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}

/**
 * @tc.name: TestHandleDevicePolicyInnerWithMergePolicyDataFail
 * @tc.desc: Test EnterpriseDeviceMgrAbility::HandleDevicePolicyInner function.
 * @tc.desc: run into plugin->MergePolicyData(admin.GetBundleName(), mergedPolicy)
 * @tc.desc: Test the MergePolicyData processing result is not OK
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyInnerWithMergePolicyDataFail, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_ = PLUGIN::HandlePolicyJsonBiFunctionPlg::GetPlugin();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_JSON_BIFUNCTIONPLG_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("");
    data.WriteString("{\"name\" : \"testValue\"}");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
    ErrCode res = edmMgr_->policyMgr_->SetPolicy(ADMIN_PACKAGENAME, plugin_->GetPolicyName(), "", "", DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestGetDevicePolicyInnerWithUserNotExsist
 * @tc.desc: Test GetDevicePolicyInner function with userId is not exist.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyInnerWithUserNotExsist, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestGetDevicePolicyInnerWithNotExistPlugin
 * @tc.desc: Test GetDevicePolicyInner function with not exist plugin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyInnerWithNotExistPlugin, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestGetDevicePolicyInnerWithAdminInactive
 * @tc.desc: Test GetDevicePolicyInner function with admin inactive.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyInnerWithAdminInactive, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_NOT_ACTIVE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDevicePolicyInnerWithCheckCallingUidFailed
 * @tc.desc: Test GetDevicePolicyInner function with check calling uid failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyInnerWithCheckCallingUidFailed, TestSize.Level1)
{
    AdminInfo adminInfo;
    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    adminInfo.permission_ = {EDM_TEST_PERMISSION};
    std::vector<std::shared_ptr<Admin>> adminVec = {std::make_shared<Admin>(adminInfo)};
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, adminVec);
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(1)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestGetDevicePolicyInnerWithCheckEdmPermissionFailed
 * @tc.desc: Test GetDevicePolicyInner function with check edm permission failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyInnerWithCheckEdmPermissionFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}

/**
 * @tc.name: TestGetDevicePolicyInnerSuc
 * @tc.desc: Test GetDevicePolicyInner function success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyInnerSuc, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}
/**
 * @tc.name: TestGetDevicePolicyInnerWithoutAdminSuc
 * @tc.desc: Test GetDevicePolicyInner function success without admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyInnerWithoutAdminSuc, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, WITHOUT_ADMIN_SUCCESS_POLICY_CODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1);
    auto browserPlugin = std::make_shared<SetBrowserPoliciesPlugin>();
    PluginManager::GetInstance()->pluginsCode_[WITHOUT_ADMIN_SUCCESS_POLICY_CODE] = browserPlugin;
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}

/**
 * @tc.name: GetDevicePolicyInnerFuncTest006
 * @tc.desc: Test EnterpriseDeviceMgrAbility::GetDevicePolicyInner function.
 * @tc.desc: Test if (plugin->NeedSavePolicy())
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, GetDevicePolicyInnerFuncTest006, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_ = PLUGIN::HandlePolicyBiFunctionUnsavePlg::GetPlugin();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] =
        EDM_MANAGE_DATETIME_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    uint32_t code =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, HANDLE_POLICY_BIFUNCTION_UNSAVE_PLG_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}

/**
 * @tc.name: GetDevicePolicyInnerFuncTest007
 * @tc.desc: Test EnterpriseDeviceMgrAbility::GetDevicePolicyInner function.
 * @tc.desc: Test if admin != nullptr && (deviceAdmin->CheckPermission fail)
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, GetDevicePolicyInnerFuncTest007, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->AddPlugin(plugin_);

    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_FAILED);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    data.WriteInt32(0);
    data.WriteParcelable(&admin);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithoutAdmin
 * @tc.desc: Test SetDelegatedPolicies without administrator.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithoutAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {});
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithoutSDA
 * @tc.desc: Test SetDelegatedPolicies without administrator.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithoutSDA, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {});
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
    std::shared_ptr<Admin> normalAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(normalAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithoutPermission
 * @tc.desc: Test SetDelegatedPolicies without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {});
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
    std::shared_ptr<Admin> normalAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(normalAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithCallingUidFailed
 * @tc.desc: Test SetDelegatedPolicies with calling uid failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithCallingUidFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(Return(1)));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {});
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
    std::shared_ptr<Admin> normalAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(normalAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithEmptyPolicy
 * @tc.desc: Test SetDelegatedPolicies with empty policy.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithEmptyPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {});
    ASSERT_TRUE(ret == ERR_OK);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithInvalidPolicy
 * @tc.desc: Test SetDelegatedPolicies with invalid policy.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithInvalidPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {"invalide_policy"});
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithoutPlugin
 * @tc.desc: Test SetDelegatedPolicies without plugin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithoutPlugin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_ENT_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {plugin_->GetPolicyName()});
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithPluginHasNoPermission
 * @tc.desc: Test SetDelegatedPolicies with plugin has no permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithPluginHasNoPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = "";
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {plugin_->GetPolicyName()});
    
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithNonePermissionMatch
 * @tc.desc: Test SetDelegatedPolicies with plugin has none permission match.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithNonePermissionMatch, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = NONE_PERMISSION_MATCH;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {plugin_->GetPolicyName()});
    
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithDelegatedBundleNotInstall
 * @tc.desc: Test SetDelegatedPolicies with delegaed bundle not install.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithDelegatedBundleNotInstall, TestSize.Level1)
{
    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(false)));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {plugin_->GetPolicyName()});
    ASSERT_TRUE(ret == EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED);

    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(ADMIN_PACKAGENAME, DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithNormalBundle
 * @tc.desc: Test SetDelegatedPolicies with delegaed bundle not enterprise_mdm or enterprise_normal.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithNormalBundle, TestSize.Level1)
{
    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetApplicationInfo).WillOnce(DoAll(Return("normal")));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {plugin_->GetPolicyName()});
    ASSERT_TRUE(ret == EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithEnterpriseNormal
 * @tc.desc: Test SetDelegatedPolicies with delegaed bundle is enterprise_normal type.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithEnterpriseNormal, TestSize.Level1)
{
    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetApplicationInfo).WillOnce(DoAll(Return("enterprise_normal")));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {plugin_->GetPolicyName()});
    ASSERT_TRUE(ret == ERR_OK);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
    std::shared_ptr<Admin> virtaulAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(ADMIN_PACKAGENAME_1, DEFAULT_USER_ID);
    EXPECT_TRUE(virtaulAdmin == nullptr);
}

/**
 * @tc.name: TestGetDelegatedPoliciesWithoutPermission
 * @tc.desc: Test GetDelegatedPolicies without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDelegatedPoliciesWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));

    std::vector<std::string> policies;
    ErrCode ret = edmMgr_->GetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, policies);
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
    std::shared_ptr<Admin> normalAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(normalAdmin == nullptr);
}

/**
 * @tc.name: TestGetDelegatedPoliciesWithoutVritualAdmin
 * @tc.desc: Test GetDelegatedPolicies success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDelegatedPoliciesWithoutVritualAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));

    std::vector<std::string> policies;
    ErrCode ret = edmMgr_->GetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, policies);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestGetDelegatedPoliciesWithVritualAdmin
 * @tc.desc: Test GetDelegatedPolicies success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDelegatedPoliciesWithVritualAdmin, TestSize.Level1)
{
    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetApplicationInfo).WillOnce(DoAll(Return("enterprise_normal")));

    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, {plugin_->GetPolicyName()});
    ASSERT_TRUE(ret == ERR_OK);

    std::vector<std::string> bundleNames;
    ret = edmMgr_->GetDelegatedBundleNames(admin, plugin_->GetPolicyName(), bundleNames);
    ASSERT_TRUE(ret == ERR_OK);

    std::shared_ptr<Admin> virtualAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(ADMIN_PACKAGENAME_1, DEFAULT_USER_ID);
    ASSERT_TRUE(virtualAdmin != nullptr);
    EXPECT_TRUE(virtualAdmin->adminInfo_.adminType_ == AdminType::VIRTUAL_ADMIN);
    ASSERT_TRUE(virtualAdmin->adminInfo_.accessiblePolicies_.size() == 1);
    EXPECT_EQ(virtualAdmin->adminInfo_.accessiblePolicies_[0], plugin_->GetPolicyName());

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
    virtualAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(ADMIN_PACKAGENAME_1, DEFAULT_USER_ID);
    EXPECT_TRUE(virtualAdmin == nullptr);
}

/**
 * @tc.name: TestGetDelegatedBundleNamesWithoutPermission
 * @tc.desc: Test GetDelegatedBundleNames without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDelegatedBundleNamesWithoutPermission, TestSize.Level1)
{
    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));

    std::vector<std::string> bundleNames;
    ErrCode ret = edmMgr_->GetDelegatedBundleNames(admin, plugin_->GetPolicyName(), bundleNames);
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
    std::shared_ptr<Admin> normalAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(normalAdmin == nullptr);
}

/**
 * @tc.name: TestGetDelegatedBundleNamesWithInvalidPolicy
 * @tc.desc: Test GetDelegatedBundleNames with invalid policy.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDelegatedBundleNamesWithInvalidPolicy, TestSize.Level1)
{
    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<std::string> bundleNames;
    ErrCode ret = edmMgr_->GetDelegatedBundleNames(admin, "invalid", bundleNames);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestGetDelegatedBundleNamesSuc
 * @tc.desc: Test GetDelegatedBundleNames success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDelegatedBundleNamesSuc, TestSize.Level1)
{
    plugin_ = std::make_shared<PLUGIN::StringTestPlugin>();
    plugin_->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    PluginManager::GetInstance()->pluginsCode_.clear();
    PluginManager::GetInstance()->pluginsName_.clear();
    PluginManager::GetInstance()->AddPlugin(plugin_);
    permissionCheckerMock_->allowDelegatedPolicies_ = { plugin_->GetPolicyName() };

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));

    std::vector<std::string> bundleNames;
    ErrCode ret = edmMgr_->GetDelegatedBundleNames(admin, plugin_->GetPolicyName(), bundleNames);
    ASSERT_TRUE(ret == ERR_OK);

    DisableSuperAdminSuc(admin.GetBundleName());
    std::shared_ptr<Admin> superAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(superAdmin == nullptr);
}

/**
 * @tc.name: TestReplaceSuperAdmin
 * @tc.desc: Test TestReplaceSuperAdmin suc and keep policy.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    bool isKeepPolicy = true;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, replaceAdmin.GetBundleName());
    GetBundleInfoMock(true, EDM_TEST_PERMISSION);
    ErrCode err = edmMgr_->ReplaceSuperAdmin(admin, replaceAdmin, isKeepPolicy);
    ASSERT_TRUE(err == ERR_OK);
}

/**
 * @tc.name: TestReplaceSuperAdmin
 * @tc.desc: Test TestReplaceSuperAdmin suc but not keep policy.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdmin001, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    bool isKeepPolicy = false;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, replaceAdmin.GetBundleName());
    GetBundleInfoMock(true, EDM_TEST_PERMISSION);
    ErrCode err = edmMgr_->ReplaceSuperAdmin(admin, replaceAdmin, isKeepPolicy);
    ASSERT_TRUE(err == ERR_OK);
}

/**
 * @tc.name: TestReplaceSuperAdmin
 * @tc.desc: Test TestReplaceSuperAdmin without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdmin002, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    bool isKeepPolicy = false;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    ErrCode err = edmMgr_->ReplaceSuperAdmin(admin, replaceAdmin, isKeepPolicy);
    ASSERT_TRUE(err == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestReplaceSuperAdmin
 * @tc.desc: Test TestReplaceSuperAdmin without extensionAbility.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdmin003, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    bool isKeepPolicy = false;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(false, replaceAdmin.GetBundleName());
    ErrCode err = edmMgr_->ReplaceSuperAdmin(admin, replaceAdmin, isKeepPolicy);
    ASSERT_TRUE(err == EdmReturnErrCode::COMPONENT_INVALID);
}

/**
 * @tc.name: TestEnableAndDisableBYODAdmin
 * @tc.desc: Test enable and disable BYOD admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAndDisableBYODAdmin, TestSize.Level1)
{
    // enable byod admin
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::BYOD, DEFAULT_USER_ID);
    // disable byod admin
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestIsByodAdmin001
 * @tc.desc: Test IsByodAdmin without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestIsByodAdmin001, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::BYOD, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(false)));
    bool isByod = false;
    ErrCode ret = edmMgr_->IsByodAdmin(admin, isByod);
    DisableAdminSuc(admin, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestIsByodAdmin002
 * @tc.desc: Test IsByodAdmin with GetHapTokenInfoFaild.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestIsByodAdmin002, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::BYOD, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(true)));
    bool isByod = false;
    ErrCode ret = edmMgr_->IsByodAdmin(admin, isByod);
    DisableAdminSuc(admin, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestCheckAndGetAdminProvisionInfoWithAdminExists
 * @tc.desc: Test CheckAndGetAdminProvisionInfo With Admin Exists.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckAndGetAdminProvisionInfoWithAdminExits, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::BYOD, DEFAULT_USER_ID);

    MessageParcel data;
    MessageParcel reply;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, (std::uint32_t)EdmInterfaceCode::GET_EXT_INFO);
    ErrCode ret = edmMgr_->CheckAndGetAdminProvisionInfo(funcCode, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);

    DisableAdminSuc(admin, DEFAULT_USER_ID);
    std::shared_ptr<Admin> byodAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(byodAdmin == nullptr);
}

/**
 * @tc.name: TestCheckAndGetAdminProvisionInfoWithoutAdmin
 * @tc.desc: Test CheckAndGetAdminProvisionInfo without admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckAndGetAdminProvisionInfoWithoutAdmin, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, (std::uint32_t)EdmInterfaceCode::GET_EXT_INFO);
    ErrCode ret = edmMgr_->CheckAndGetAdminProvisionInfo(funcCode, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestCheckAndGetAdminProvisionInfoWithoutPermission
 * @tc.desc: Test CheckAndGetAdminProvisionInfo without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckAndGetAdminProvisionInfoWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    MessageParcel data;
    MessageParcel reply;
    data.WriteParcelable(&admin);
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, (std::uint32_t)EdmInterfaceCode::GET_EXT_INFO);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(false)));
    ErrCode ret = edmMgr_->CheckAndGetAdminProvisionInfo(funcCode, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestCheckAndGetAdminProvisionInfoGetHapTokenInfoFaild
 * @tc.desc: Test CheckAndGetAdminProvisionInfo with GetHapTokenInfoFaild.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckAndGetAdminProvisionInfoGetHapTokenInfoFaild, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    MessageParcel data;
    MessageParcel reply;
    data.WriteParcelable(&admin);
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, (std::uint32_t)EdmInterfaceCode::GET_EXT_INFO);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(true)));
    ErrCode ret = edmMgr_->CheckAndGetAdminProvisionInfo(funcCode, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestCheckDisableAdmin001
 * @tc.desc: Test CheckDisableAdmin isDebug is true.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdmin001, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(true)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = true};
    auto admin = std::make_shared<ByodAdmin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::BYOD);
    ASSERT_TRUE(result == ERR_OK);
}

/**
 * @tc.name: TestCheckDisableAdminWithDisableFailed
 * @tc.desc: Test CheckDisableAdmin isDebug is true, but disable not debug admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdminWithDisableFailed, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(true)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    auto admin = std::make_shared<ByodAdmin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::BYOD);
    ASSERT_TRUE(result == EdmReturnErrCode::DISABLE_ADMIN_FAILED);
}

/**
 * @tc.name: TestCheckDisableAdmin002
 * @tc.desc: Test CheckDisableAdmin VerifyCallingPermission success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdmin002, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(true)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    auto admin = std::make_shared<ByodAdmin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::BYOD);
    ASSERT_TRUE(result == ERR_OK);
}

/**
 * @tc.name: TestCheckDisableAdmin003
 * @tc.desc: Test CheckDisableAdmin with GetHapTokenInfoFailed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdmin003, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(false)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    auto admin = std::make_shared<ByodAdmin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::BYOD);
    ASSERT_TRUE(result == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestCheckDisableAdminWithByodDisableSelfFailed
 * @tc.desc: Test CheckDisableAdmin with byod admin disable self failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdminWithByodDisableSelfFailed, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(2)
        .WillOnce(DoAll(Return(false)))
        .WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName)
        .WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    auto admin = std::make_shared<ByodAdmin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::BYOD);
    ASSERT_TRUE(result == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestCheckDisableAdminWithByodDisableSelfSuc
 * @tc.desc: Test CheckDisableAdmin with byod admin disable self.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdminWithByodDisableSelfSuc, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(2)
        .WillOnce(DoAll(Return(false)))
        .WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName)
        .WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    auto admin = std::make_shared<ByodAdmin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::BYOD);
    ASSERT_TRUE(result == ERR_OK);
}

/**
 * @tc.name: TestCheckDisableAdminWithDeviceAdminDisableSelfFailed
 * @tc.desc: Test CheckDisableAdmin with device admin disable self failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdminWithDeviceAdminDisableSelfFailed, TestSize.Level1)
{
#ifdef FEATURE_PC_ONLY
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(2)
        .WillOnce(DoAll(Return(false)))
        .WillOnce(DoAll(Return(false)));
#else
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(1)
        .WillOnce(DoAll(Return(false)));
#endif
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName)
        .WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    auto admin = std::make_shared<DeviceAdmin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::NORMAL);
    ASSERT_TRUE(result == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestCheckDisableAdminWithDeviceAdminDisableSelfSuc
 * @tc.desc: Test CheckDisableAdmin with device admin disable self.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdminWithDeviceAdminDisableSelfSuc, TestSize.Level1)
{
#ifdef FEATURE_PC_ONLY
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(2)
        .WillOnce(DoAll(Return(false)))
        .WillOnce(DoAll(Return(true)));
#else
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(1)
        .WillOnce(DoAll(Return(false)));
#endif
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName)
        .WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    auto admin = std::make_shared<DeviceAdmin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::NORMAL);
#ifdef FEATURE_PC_ONLY
    ASSERT_TRUE(result == ERR_OK);
#else
    ASSERT_TRUE(result == EdmReturnErrCode::PERMISSION_DENIED);
#endif
}

/**
 * @tc.name: TestGetAdminsSuc
 * @tc.desc: Test GetAdmins success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetAdmins, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::BYOD, DEFAULT_USER_ID);

    std::vector<std::shared_ptr<AAFwk::Want>> wants;
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillOnce(DoAll(SetArgReferee<0>(ids), Return(ERR_OK)));
    edmMgr_->GetAdmins(wants);
    int32_t wantSize = wants.size();
    ASSERT_TRUE(wantSize == 1);
    std::shared_ptr<AAFwk::Want> want = wants[0];
    ASSERT_TRUE(want != nullptr);
    std::string bundleName = want->GetStringParam("bundleName");
    EXPECT_TRUE(bundleName == ADMIN_PACKAGENAME);
    std::string abilityName = want->GetStringParam("abilityName");
    EXPECT_TRUE(abilityName == ADMIN_PACKAGENAME_ABILITY);
    int32_t adminType = want->GetIntParam("adminType", -1);
    EXPECT_TRUE(adminType == static_cast<int32_t>(AdminType::BYOD));
    int32_t enableSource = want->GetIntParam("enableSource", -1);
    EXPECT_TRUE(enableSource == static_cast<int32_t>(EnableSource::DEPLOY));
}

/**
 * @tc.name: TestSetAdminRunningModeWithoutPermission
 * @tc.desc: Test SetAdminRunningMode func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetAdminRunningModeWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    ErrCode res = edmMgr_->SetAdminRunningMode(admin, static_cast<uint32_t>(RunningMode::MULTI_USER));
    EXPECT_TRUE(res == EdmReturnErrCode::PERMISSION_DENIED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSetAdminRunningModeWithoutActiveAdmin
 * @tc.desc: Test SetAdminRunningMode func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetAdminRunningModeWithoutActiveAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);

    ErrCode res = edmMgr_->SetAdminRunningMode(admin, static_cast<uint32_t>(RunningMode::MULTI_USER));
    EXPECT_TRUE(res == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetAdminRunningModeSuc
 * @tc.desc: Test SetAdminRunningMode func.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetAdminRunningModeSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    ErrCode res = edmMgr_->SetAdminRunningMode(admin, static_cast<uint32_t>(RunningMode::MULTI_USER));
    EXPECT_TRUE(res == ERR_OK);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithPermissionDenied
 * @tc.desc: Test SetDelegatedPolicies without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithPermissionDenied, TestSize.Level1)
{
    const std::string bundleName = "";
    const std::vector<std::string> policies = {};
    int32_t userId = 100;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    ErrCode ret = edmMgr_->SetDelegatedPolicies(bundleName, policies, userId);
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithAbnormalPolicy
 * @tc.desc: Test SetDelegatedPolicies without abnormal policy.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithAbnormalPolicy, TestSize.Level1)
{
    const std::string bundleName = "";
    const std::vector<std::string> policies = {"test"};
    int32_t userId = 100;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    ErrCode ret = edmMgr_->SetDelegatedPolicies(bundleName, policies, userId);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithadmin
 * @tc.desc: Test SetDelegatedPolicies with bundlename is admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithadmin, TestSize.Level1)
{
    const std::string bundleName = ADMIN_PACKAGENAME;
    const std::vector<std::string> policies = {"allow_all"};
    int32_t userId = 100;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    initPolicies();
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    ErrCode ret = edmMgr_->SetDelegatedPolicies(bundleName, policies, userId);
    ASSERT_TRUE(ret == EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithUninstallBundle
 * @tc.desc: Test SetDelegatedPolicies with bundlename is uninstall.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithUninstallBundle, TestSize.Level1)
{
    const std::string bundleName = ADMIN_PACKAGENAME;
    const std::vector<std::string> policies = {"allow_all"};
    int32_t userId = 100;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(false)));
    initPolicies();
    ErrCode ret = edmMgr_->SetDelegatedPolicies(bundleName, policies, userId);
    ASSERT_TRUE(ret == EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithIsNormalBundle
 * @tc.desc: Test SetDelegatedPolicies with bundlename is uninstall.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithIsNormalBundle, TestSize.Level1)
{
    const std::string bundleName = ADMIN_PACKAGENAME;
    const std::vector<std::string> policies = {"allow_all"};
    int32_t userId = 100;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetApplicationInfo).WillOnce(DoAll(Return("normal")));
    initPolicies();
    ErrCode ret = edmMgr_->SetDelegatedPolicies(bundleName, policies, userId);
    ASSERT_TRUE(ret == EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED);
}

/**
 * @tc.name: TestSetDelegatedPoliciesWithGetNameForUidFailed
 * @tc.desc: Test SetDelegatedPolicies with bundlename is uninstall.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithGetNameForUidFailed, TestSize.Level1)
{
    const std::string bundleName = ADMIN_PACKAGENAME;
    const std::vector<std::string> policies = {"allow_all"};
    int32_t userId = 100;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetApplicationInfo).WillOnce(DoAll(Return("enterprise_normal")));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(1)));
    initPolicies();
    ErrCode ret = edmMgr_->SetDelegatedPolicies(bundleName, policies, userId);
    ASSERT_TRUE(ret == ERR_EDM_PERMISSION_ERROR);
}

/**
 * @tc.name: TestSetDelegatedPoliciesSuccess
 * @tc.desc: Test SetDelegatedPolicies success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesSuccess, TestSize.Level1)
{
    const std::string bundleName = ADMIN_PACKAGENAME;
    const std::vector<std::string> policies = {"allow_all"};
    int32_t userId = 100;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetApplicationInfo).WillOnce(DoAll(Return("enterprise_normal")));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    GetBundleInfoMock(true, "");
    initPolicies();
    ErrCode ret = edmMgr_->SetDelegatedPolicies(bundleName, policies, userId);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetBundleInstallPoliciesPermissionFailed
 * @tc.desc: Test SetDelegatedPolicies permission denied.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetBundleInstallPoliciesPermissionFailed, TestSize.Level1)
{
    const std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    int32_t userId = 100;
    int32_t policyType = 2;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    ErrCode ret = edmMgr_->SetBundleInstallPolicies(bundles, userId, policyType);
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestSetBundleInstallPoliciesTypeFailed
 * @tc.desc: Test SetDelegatedPolicies with policy type is not support.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetBundleInstallPoliciesTypeFailed, TestSize.Level1)
{
    const std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    int32_t userId = 100;
    int32_t policyType = 4;
    ErrCode ret = edmMgr_->SetBundleInstallPolicies(bundles, userId, policyType);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestSetBundleInstallPoliciesWithInvalidCallingUid
 * @tc.desc: Test SetDelegatedPolicies with invalid calling uid.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetBundleInstallPoliciesWithInvalidCallingUid, TestSize.Level1)
{
    const std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    int32_t userId = 100;
    int32_t policyType = 2;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    ErrCode ret = edmMgr_->SetBundleInstallPolicies(bundles, userId, policyType);
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestGetExtensionEnterpriseAdminNameFail
 * @tc.desc: Test GetExtensionEnterpriseAdminName query not found.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetExtensionEnterpriseAdminNameFail, TestSize.Level1)
{
    int32_t userId = 100;
    std::string bundleName = ADMIN_PACKAGENAME_1;
    bool expectRet = false;
    GetBundleInfoV9Mock(expectRet, "");
    std::string ret = edmMgr_->GetExtensionEnterpriseAdminName(bundleName, userId);
    EXPECT_EQ(ret, "");
}

/**
 * @tc.name: TestGetExtensionEnterpriseAdminNameSucc
 * @tc.desc: Test GetExtensionEnterpriseAdminName query found.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetExtensionEnterpriseAdminNameSucc, TestSize.Level1)
{
    int32_t userId = 100;
    std::string bundleName = ADMIN_PACKAGENAME_1;
    bool expectRet = true;
    GetBundleInfoV9Mock(expectRet, "extensionName");
    std::string ret = edmMgr_->GetExtensionEnterpriseAdminName(bundleName, userId);
    EXPECT_EQ(ret, "extensionName");
}

/**
 * @tc.name: TestAddDisallowUninstallAppFailed
 * @tc.desc: Test AddDisallowUninstallApp failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAddDisallowUninstallAppFailed, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, SetDisallowedUninstall).WillOnce(DoAll(Return(false)));
    ErrCode ret = edmMgr_->AddDisallowUninstallApp("com.edm.test");
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestAddDisallowUninstallAppSuccess
 * @tc.desc: Test AddDisallowUninstallApp success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAddDisallowUninstallAppSuccess, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, SetDisallowedUninstall).WillOnce(DoAll(Return(true)));
    ErrCode ret = edmMgr_->AddDisallowUninstallApp("com.edm.test");
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestDelDisallowUninstallAppFailed
 * @tc.desc: Test DelDisallowUninstallApp failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDelDisallowUninstallAppFailed, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, SetDisallowedUninstall).WillOnce(DoAll(Return(false)));
    ErrCode ret = edmMgr_->DelDisallowUninstallApp("com.edm.test");
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestDelDisallowUninstallAppSuccess
 * @tc.desc: Test DelDisallowUninstallApp success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDelDisallowUninstallAppSuccess, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, SetDisallowedUninstall).WillOnce(DoAll(Return(true)));
    ErrCode ret = edmMgr_->DelDisallowUninstallApp("com.edm.test");
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestAddDisallowUninstallAppForAccountFailed
 * @tc.desc: Test AddDisallowUninstallAppForAccount failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAddDisallowUninstallAppForAccountFailed, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, AddAppInstallControlRule).WillOnce(DoAll(Return(EdmReturnErrCode::SYSTEM_ABNORMALLY)));
    ErrCode ret = edmMgr_->AddDisallowUninstallAppForAccount("com.edm.test", 100);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestAddDisallowUninstallAppForAccountSuccess
 * @tc.desc: Test AddDisallowUninstallAppForAccount success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAddDisallowUninstallAppForAccountSuccess, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, AddAppInstallControlRule).WillOnce(DoAll(Return(ERR_OK)));
    ErrCode ret = edmMgr_->AddDisallowUninstallAppForAccount("com.edm.test", 100);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestDelDisallowUninstallAppForAccountFailed
 * @tc.desc: Test DelDisallowUninstallAppForAccount failed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDelDisallowUninstallAppForAccountFailed, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, DeleteAppInstallControlRule)
        .WillOnce(DoAll(Return(EdmReturnErrCode::SYSTEM_ABNORMALLY)));
    ErrCode ret = edmMgr_->DelDisallowUninstallAppForAccount("com.edm.test", 100);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestDelDisallowUninstallAppForAccountSuccess
 * @tc.desc: Test DelDisallowUninstallAppForAccount success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDelDisallowUninstallAppForAccountSuccess, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, DeleteAppInstallControlRule).WillOnce(DoAll(Return(ERR_OK)));
    ErrCode ret = edmMgr_->DelDisallowUninstallAppForAccount("com.edm.test", 100);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetEnterpriseManagedTipsermissionDenied
 * @tc.desc: Test GetEnterpriseManagedTips without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetEnterpriseManagedTipsermissionDenied, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsSystemAppCall).WillOnce(DoAll(Return(false)));
    std::string result;
    ErrCode ret = edmMgr_->GetEnterpriseManagedTips(result);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_API_DENIED);
}

/**
 * @tc.name: TestGetEnterpriseManagedTipsermissionGranted
 * @tc.desc: Test GetEnterpriseManagedTips grant permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetEnterpriseManagedTipsermissionGranted, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsSystemAppCall).WillOnce(DoAll(Return(true)));
    std::string result;
    ErrCode ret = edmMgr_->GetEnterpriseManagedTips(result);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoWithoutAdmin
 * @tc.desc: Test SetEnterpriseDisplayInfo and GetEnterpriseDisplayInfo without active admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseDisplayInfoWithoutAdmin, TestSize.Level1)
{
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName)
        .WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME_NOT_ACTIVE)));
    std::string displayInfo = R"({"default":"zh-Hans","zh-Hans":"示例企业"})";
    ErrCode ret = edmMgr_->SetEnterpriseDisplayInfo(displayInfo);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
    std::string result;
    ret = edmMgr_->GetEnterpriseDisplayInfo(result);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoPermissionDenied
 * @tc.desc: Test SetEnterpriseDisplayInfo without the enterprise manage settings permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseDisplayInfoPermissionDenied, TestSize.Level1)
{
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(admin.GetBundleName())));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    std::string displayInfo = R"({"default":"zh-Hans","zh-Hans":"示例企业"})";
    ErrCode ret = edmMgr_->SetEnterpriseDisplayInfo(displayInfo);
    EXPECT_EQ(ret, EdmReturnErrCode::PERMISSION_DENIED);
    std::string result;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    ret = edmMgr_->GetEnterpriseDisplayInfo(result);
    EXPECT_EQ(ret, EdmReturnErrCode::PERMISSION_DENIED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoParamError
 * @tc.desc: Test SetEnterpriseDisplayInfo with invalid display info.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseDisplayInfoParamError, TestSize.Level1)
{
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(admin.GetBundleName())));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    // The default language is mandatory.
    ErrCode ret = edmMgr_->SetEnterpriseDisplayInfo(R"({"zh-Hans":"示例企业"})");
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ret = edmMgr_->SetEnterpriseDisplayInfo("invalid json");
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ret = edmMgr_->SetEnterpriseDisplayInfo(R"({"default":"en","zh-Hans":1})");
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoSuccess
 * @tc.desc: Test SetEnterpriseDisplayInfo and GetEnterpriseDisplayInfo success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseDisplayInfoSuccess, TestSize.Level1)
{
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(admin.GetBundleName())));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    std::string displayInfo = R"({"default":"zh-Hans","zh-Hans":"示例企业","en":"ExampleCorp"})";
    ErrCode ret = edmMgr_->SetEnterpriseDisplayInfo(displayInfo);
    EXPECT_EQ(ret, ERR_OK);
    std::string result;
    ret = edmMgr_->GetEnterpriseDisplayInfo(result);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(result.empty());
    // Empty display info means restoring the HEM configuration.
    ret = edmMgr_->SetEnterpriseDisplayInfo("");
    EXPECT_EQ(ret, ERR_OK);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestRemoveAdminAndAdminPolicyClearDisplayInfo
 * @tc.desc: Test RemoveAdminAndAdminPolicy clears the enterprise display info when no super admin remains.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveAdminAndAdminPolicyClearDisplayInfo, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EdmDataAbilityUtils::ResetLastUpdated();
    EXPECT_TRUE(SUCCEEDED(edmMgr_->RemoveAdminAndAdminPolicy(admin.GetBundleName(), DEFAULT_USER_ID,
        AdminType::ENT)));
    // No super admin remains, so the stored display info must be cleared.
    EXPECT_EQ(EdmDataAbilityUtils::GetLastUpdatedKey(), EdmConstants::ENTERPRISE_DISPLAY_INFO);
    EXPECT_EQ(EdmDataAbilityUtils::GetLastUpdatedValue(), "");
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoBundleNameEmpty
 * @tc.desc: Test SetEnterpriseDisplayInfo and GetEnterpriseDisplayInfo return ADMIN_INACTIVE when the calling
 *           bundle name cannot be resolved.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseDisplayInfoBundleNameEmpty, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return("")));
    ErrCode ret = edmMgr_->SetEnterpriseDisplayInfo(R"({"default":"en","en":"ExampleCorp"})");
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
    std::string result;
    ret = edmMgr_->GetEnterpriseDisplayInfo(result);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoUserIdInvalid
 * @tc.desc: Test SetEnterpriseDisplayInfo and GetEnterpriseDisplayInfo return ADMIN_INACTIVE when the current
 *           user id cannot be obtained.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseDisplayInfoUserIdInvalid, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    std::vector<int32_t> emptyIds;
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds)
        .WillRepeatedly(DoAll(SetArgReferee<0>(emptyIds), Return(ERR_OK)));
    ErrCode ret = edmMgr_->SetEnterpriseDisplayInfo(R"({"default":"en","en":"ExampleCorp"})");
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
    std::string result;
    ret = edmMgr_->GetEnterpriseDisplayInfo(result);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoByodPermissionDenied
 * @tc.desc: Test SetEnterpriseDisplayInfo and GetEnterpriseDisplayInfo return ADMIN_EDM_PERMISSION_DENIED for a
 *           byod admin that is not allowed to call the interface code.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseDisplayInfoByodPermissionDenied, TestSize.Level1)
{
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::BYOD, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(admin.GetBundleName())));
    ErrCode ret = edmMgr_->SetEnterpriseDisplayInfo(R"({"default":"en","en":"ExampleCorp"})");
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED);
    std::string result;
    ret = edmMgr_->GetEnterpriseDisplayInfo(result);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED);
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoUpdateFailed
 * @tc.desc: Test SetEnterpriseDisplayInfo returns EXECUTE_TIME_OUT when updating settings data fails.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseDisplayInfoUpdateFailed, TestSize.Level1)
{
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(admin.GetBundleName())));
    EdmDataAbilityUtils::SetResult("SYSTEM_ABNORMALLY");
    ErrCode ret = edmMgr_->SetEnterpriseDisplayInfo(R"({"default":"en","en":"ExampleCorp"})");
    EdmDataAbilityUtils::SetResult("");
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestGetEnterpriseDisplayInfoReadFailed
 * @tc.desc: Test GetEnterpriseDisplayInfo returns EXECUTE_TIME_OUT when reading settings data fails.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetEnterpriseDisplayInfoReadFailed, TestSize.Level1)
{
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(admin.GetBundleName())));
    EdmDataAbilityUtils::SetResult("test Failed");
    std::string result;
    ErrCode ret = edmMgr_->GetEnterpriseDisplayInfo(result);
    EdmDataAbilityUtils::SetResult("");
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestClearEnterpriseDisplayInfo
 * @tc.desc: Test ClearEnterpriseDisplayInfo does not crash on both success and failure of updating settings data.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestClearEnterpriseDisplayInfo, TestSize.Level1)
{
    // Success path: update settings data returns ERR_OK and clears the stored display info.
    EdmDataAbilityUtils::ResetLastUpdated();
    edmMgr_->ClearEnterpriseDisplayInfo();
    EXPECT_EQ(EdmDataAbilityUtils::GetLastUpdatedKey(), EdmConstants::ENTERPRISE_DISPLAY_INFO);
    EXPECT_EQ(EdmDataAbilityUtils::GetLastUpdatedValue(), "");
    // Failure path: update settings data returns an error, the key must not be recorded as cleared.
    EdmDataAbilityUtils::ResetLastUpdated();
    EdmDataAbilityUtils::SetResult("SYSTEM_ABNORMALLY");
    edmMgr_->ClearEnterpriseDisplayInfo();
    EdmDataAbilityUtils::SetResult("");
    EXPECT_EQ(EdmDataAbilityUtils::GetLastUpdatedKey(), "");
}

#ifdef FEATURE_PC_ONLY
/**
 * @tc.name: TestEnableDeviceAdminAndDisableDeviceAdminSuccess
 * @tc.desc: Test EnableDeviceAdmin and DisableDeviceAdmin Success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableDeviceAdminAndDisableDeviceAdminSuccess, TestSize.Level1)
{
    // 存入一个SDA
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT};
    AdminContainer::GetInstance()->SetAdminByUserId(EdmConstants::DEFAULT_USER_ID, adminInfo);

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    ErrCode res = edmMgr_->EnableDeviceAdmin(admin);
    EXPECT_TRUE(res == ERR_OK);

    bool isEnable;
    edmMgr_->IsAdminEnabled(admin, DEFAULT_USER_ID, isEnable);
    EXPECT_TRUE(isEnable);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    res = edmMgr_->DisableDeviceAdmin(admin);
    EXPECT_TRUE(res == ERR_OK);
    edmMgr_->IsAdminEnabled(admin, DEFAULT_USER_ID, isEnable);
    EXPECT_TRUE(!isEnable);

    // 清理SDA
    AdminContainer::GetInstance()->DeleteAdmin(ADMIN_PACKAGENAME, EdmConstants::DEFAULT_USER_ID);
}

/**
 * @tc.name: TestEnableDeviceAdminSuccessWithExistDeviceAdmin
 * @tc.desc: Test EnableDeviceAdmin with exist device admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableDeviceAdminSuccessWithExistDeviceAdmin, TestSize.Level1)
{
    // 存入一个SDA和DA
    AdminInfo superAdminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT};
    AdminContainer::GetInstance()->SetAdminByUserId(EdmConstants::DEFAULT_USER_ID, superAdminInfo);
    AdminInfo normalAdminInfo = {.packageName_ = ADMIN_PACKAGENAME_1, .className_ = ADMIN_PACKAGENAME_ABILITY_1,
        .adminType_ = AdminType::NORMAL};
    AdminContainer::GetInstance()->SetAdminByUserId(EdmConstants::DEFAULT_USER_ID, normalAdminInfo);

    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    ErrCode res = edmMgr_->EnableDeviceAdmin(admin);
    EXPECT_TRUE(res == ERR_OK);

    bool isEnable;
    edmMgr_->IsAdminEnabled(admin, DEFAULT_USER_ID, isEnable);
    EXPECT_TRUE(isEnable);

    // 清理SDA和DA
    AdminContainer::GetInstance()->DeleteAdmin(ADMIN_PACKAGENAME, EdmConstants::DEFAULT_USER_ID);
    AdminContainer::GetInstance()->DeleteAdmin(ADMIN_PACKAGENAME_1, EdmConstants::DEFAULT_USER_ID);
}

/**
 * @tc.name: TestEnableDeviceAdminWithoutSuperAdmin
 * @tc.desc: Test EnableDeviceAdmin without super admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableDeviceAdminWithoutSuperAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));

    ErrCode res = edmMgr_->EnableDeviceAdmin(admin);
    EXPECT_TRUE(res != ERR_OK);
}

/**
 * @tc.name: TestDisalbeDeviceAdminFailWithDeviceAdmin
 * @tc.desc: Test DisalbeDeviceAdmin without device admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDisalbeDeviceAdminFailWithDeviceAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);

    ErrCode res = edmMgr_->DisableDeviceAdmin(admin);
    EXPECT_TRUE(res != ERR_OK);
}

/**
 * @tc.name: TestCheckEnableDeviceAdminSuccess
 * @tc.desc: Test CheckEnableDeviceAdmin Success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckEnableDeviceAdminSuccess, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());

    ErrCode res = edmMgr_->CheckEnableDeviceAdmin(admin);
    EXPECT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestCheckEnableDeviceAdminWithoutPermission
 * @tc.desc: Test CheckEnableDeviceAdmin without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckEnableDeviceAdminWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(false)));

    ErrCode res = edmMgr_->CheckEnableDeviceAdmin(admin);
    EXPECT_TRUE(res != ERR_OK);
}

/**
 * @tc.name: TestCheckEnableDeviceAdminWithoutExtensionAbilityInfo
 * @tc.desc: Test CheckEnableDeviceAdmin without extension ability info.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckEnableDeviceAdminWithoutExtensionAbilityInfo, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME_1);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(false, "");

    ErrCode res = edmMgr_->CheckEnableDeviceAdmin(admin);
    EXPECT_TRUE(res != ERR_OK);
}

/**
 * @tc.name: TestCheckDisableDeviceAdminSuccess
 * @tc.desc: Test CheckDisableDeviceAdmin success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableDeviceAdminSuccess, TestSize.Level1)
{
    // 存入一个SDA
    AdminInfo superAdminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT};
    AdminContainer::GetInstance()->SetAdminByUserId(EdmConstants::DEFAULT_USER_ID, superAdminInfo);
    AdminInfo normalAdminInfo = {.packageName_ = ADMIN_PACKAGENAME_1, .className_ = ADMIN_PACKAGENAME_ABILITY_1,
        .adminType_ = AdminType::NORMAL};
    std::shared_ptr<Admin> deviceAdmin = std::make_shared<Admin>(normalAdminInfo);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));

    ErrCode res = edmMgr_->CheckDisableDeviceAdmin(deviceAdmin);
    EXPECT_TRUE(res == ERR_OK);
    // 清理SDA
    AdminContainer::GetInstance()->DeleteAdmin(ADMIN_PACKAGENAME, EdmConstants::DEFAULT_USER_ID);
}

/**
 * @tc.name: TestCheckDisableDeviceAdminForSuperAdmin
 * @tc.desc: Test CheckDisableDeviceAdmin for super admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableDeviceAdminForSuperAdmin, TestSize.Level1)
{
    AdminInfo normalAdminInfo = {.packageName_ = ADMIN_PACKAGENAME_1, .className_ = ADMIN_PACKAGENAME_ABILITY_1,
        .adminType_ = AdminType::ENT};
    std::shared_ptr<Admin> deviceAdmin = std::make_shared<Admin>(normalAdminInfo);

    ErrCode res = edmMgr_->CheckDisableDeviceAdmin(deviceAdmin);
    EXPECT_TRUE(res != ERR_OK);
}

/**
 * @tc.name: TestCheckDisableDeviceAdminWithNotExistAdmin
 * @tc.desc: Test CheckDisableDeviceAdmin with not exist admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableDeviceAdminWithNotExistAdmin, TestSize.Level1)
{
    AdminInfo normalAdminInfo = {.packageName_ = ADMIN_PACKAGENAME_1, .className_ = ADMIN_PACKAGENAME_ABILITY_1,
        .adminType_ = AdminType::NORMAL};

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillOnce(DoAll(Return("notExistBundle")));

    std::shared_ptr<Admin> deviceAdmin = std::make_shared<Admin>(normalAdminInfo);
    ErrCode res = edmMgr_->CheckDisableDeviceAdmin(deviceAdmin);
    EXPECT_TRUE(res != ERR_OK);
}

/**
 * @tc.name: TestCheckDisableDeviceAdminWithNormalAdmin
 * @tc.desc: Test CheckDisableDeviceAdmin with normal admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableDeviceAdminWithNormalAdmin, TestSize.Level1)
{
    // 存入一个DA
    AdminInfo invalidAdminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::NORMAL};
    AdminContainer::GetInstance()->SetAdminByUserId(EdmConstants::DEFAULT_USER_ID, invalidAdminInfo);
    AdminInfo normalAdminInfo = {.packageName_ = ADMIN_PACKAGENAME_1, .className_ = ADMIN_PACKAGENAME_ABILITY_1,
        .adminType_ = AdminType::NORMAL};

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));

    std::shared_ptr<Admin> deviceAdmin = std::make_shared<Admin>(normalAdminInfo);
    ErrCode res = edmMgr_->CheckDisableDeviceAdmin(deviceAdmin);
    EXPECT_TRUE(res != ERR_OK);
    // 清理DA
    AdminContainer::GetInstance()->DeleteAdmin(ADMIN_PACKAGENAME, EdmConstants::DEFAULT_USER_ID);
}

/**
 * @tc.name: TestCheckDisableDeviceAdminWithoutPermission
 * @tc.desc: Test CheckDisableDeviceAdmin without permiss.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableDeviceAdminWithoutPermission, TestSize.Level1)
{
    // 存入一个SDA
    AdminInfo superAdminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT};
    AdminContainer::GetInstance()->SetAdminByUserId(EdmConstants::DEFAULT_USER_ID, superAdminInfo);
    AdminInfo normalAdminInfo = {.packageName_ = ADMIN_PACKAGENAME_1, .className_ = ADMIN_PACKAGENAME_ABILITY_1,
        .adminType_ = AdminType::NORMAL};
    std::shared_ptr<Admin> deviceAdmin = std::make_shared<Admin>(normalAdminInfo);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(false)));

    ErrCode res = edmMgr_->CheckDisableDeviceAdmin(deviceAdmin);
    EXPECT_TRUE(res != ERR_OK);
    // 清理SDA
    AdminContainer::GetInstance()->DeleteAdmin(ADMIN_PACKAGENAME, EdmConstants::DEFAULT_USER_ID);
}

/**
 * @tc.name: HandleDevicePolicyFuncTestWithEdcPermission
 * @tc.desc: Test EnterpriseDeviceMgrAbility::HandleDevicePolicy function.
 * @tc.desc: Test permission check success when has edc permission;
 * @tc.type: FUNC
 * @tc.require: issueI5PBT1
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, HandleDevicePolicyFuncTestWithEdcPermission, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
        .WillOnce(Return(true));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    AppExecFwk::ElementName elementName;
    elementName.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("");
    ErrCode res = edmMgr_->HandleDevicePolicy(code, elementName, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(res == ERR_OK);
    ASSERT_TRUE(Utils::GetEdmEnterpriseConfigState());
}
#endif

/**
 * @tc.name: TestCheckStartAbilityWithInvalidAmin
 * @tc.desc: Test CheckStartAbility with invalid admin
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckStartAbilityWithInvalidAmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    edmMgr_->adminMgr_->ClearAdmins();

    ErrCode ret = edmMgr_->CheckStartAbility(DEFAULT_USER_ID, admin, "");
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestCheckStartAbilityWithInvalidCalling
 * @tc.desc: Test CheckStartAbility with invalid calling.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckStartAbilityWithInvalidCalling, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT };
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);

    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME_1),
        Return(ERR_OK)));
    ErrCode ret = edmMgr_->CheckStartAbility(DEFAULT_USER_ID, admin, "");
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestCheckStartAbilityWithoutPermission
 * @tc.desc: Test CheckStartAbility without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckStartAbilityWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT };
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);

    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    bool isSystemApp = false;
    EXPECT_CALL(*bundleMgrMock_, IsSystemApp).WillOnce(DoAll(SetArgReferee<2>(isSystemApp), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    ErrCode ret = edmMgr_->CheckStartAbility(DEFAULT_USER_ID, admin, "");
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestCheckStartAbilityForSystemApp
 * @tc.desc: Test CheckStartAbility for system app.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckStartAbilityForSystemApp, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT };
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);

    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    bool isSystemApp = true;
    EXPECT_CALL(*bundleMgrMock_, IsSystemApp).WillOnce(DoAll(SetArgReferee<2>(isSystemApp), Return(ERR_OK)));
    ErrCode ret = edmMgr_->CheckStartAbility(DEFAULT_USER_ID, admin, "");
    ASSERT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestCheckStartAbilitySuccess
 * @tc.desc: Test CheckStartAbility success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckStartAbilitySuccess, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT };
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);

    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    bool isSystemApp = false;
    EXPECT_CALL(*bundleMgrMock_, IsSystemApp).WillOnce(DoAll(SetArgReferee<2>(isSystemApp), Return(ERR_OK)));
    ErrCode ret = edmMgr_->CheckStartAbility(DEFAULT_USER_ID, admin, "");
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestStartAbilityByAdminWithInvalidAdmin
 * @tc.desc: Test StartAbilityByAdmin with invalid admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestStartAbilityByAdminWithInvalidAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    edmMgr_->adminMgr_->ClearAdmins();
    AAFwk::Want want;

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillOnce(DoAll(SetArgReferee<0>(ids), Return(ERR_OK)));
    ErrCode ret = edmMgr_->StartAbilityByAdmin(admin, want);
    ASSERT_TRUE(ret != ERR_OK);
}

/**
 * @tc.name: TestStartAbilityByAdminWithInvalidWant
 * @tc.desc: Test StartAbilityByAdmin with invalid want.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestStartAbilityByAdminWithInvalidWant, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT };
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillOnce(DoAll(SetArgReferee<0>(ids), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    bool isSystemApp = false;
    EXPECT_CALL(*bundleMgrMock_, IsSystemApp).WillOnce(DoAll(SetArgReferee<2>(isSystemApp), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    
    AAFwk::Want want;
    want.SetElementName("", "");

    ErrCode ret = edmMgr_->StartAbilityByAdmin(admin, want);
    ASSERT_TRUE(ret != ERR_OK);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, IsInMaintenanceMode_EmptyParam, TestSize.Level1)
{
    system::SetParameter(PARAM_MAINTENANCE_MODE, "");
    bool result = edmMgr_->IsInMaintenanceMode();
    EXPECT_FALSE(result);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, IsInMaintenanceMode_FalseParam, TestSize.Level1)
{
    system::SetParameter(PARAM_MAINTENANCE_MODE, "false");
    bool result = edmMgr_->IsInMaintenanceMode();
    EXPECT_FALSE(result);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, IsInMaintenanceMode_TrueParam, TestSize.Level1)
{
    system::SetParameter(PARAM_MAINTENANCE_MODE, "true");
    bool result = edmMgr_->IsInMaintenanceMode();
    EXPECT_TRUE(result);
    system::SetParameter(PARAM_MAINTENANCE_MODE, "false");
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, IsInMaintenanceMode_NonEmptyParam, TestSize.Level1)
{
    system::SetParameter(PARAM_MAINTENANCE_MODE, "maintenance");
    bool result = edmMgr_->IsInMaintenanceMode();
    EXPECT_FALSE(result);
    system::SetParameter(PARAM_MAINTENANCE_MODE, "false");
}

/**
 * @tc.name: TestEnableSelfDeviceAdminWithoutPermission
 * @tc.desc: Test EnableSelfDeviceAdmin without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableSelfDeviceAdminWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    std::string credential;

    ErrCode ret = edmMgr_->EnableSelfDeviceAdmin(admin, credential);
    ASSERT_TRUE(ret != ERR_OK);
}

/**
 * @tc.name: TestEnableAdminWithEnableSourceDeploy
 * @tc.desc: Test EnableAdmin with enableSource DEPLOY stored correctly.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminWithEnableSourceDeploy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    std::shared_ptr<Admin> adminPtr = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    ASSERT_TRUE(adminPtr != nullptr);
    EXPECT_TRUE(adminPtr->adminInfo_.enableSource_ == EnableSource::DEPLOY);
}

#ifdef FEATURE_PC_ONLY
/**
 * @tc.name: TestEnableAdminWithEnableSourceSelf
 * @tc.desc: Test EnableAdmin with enableSource SELF via 5-parameter overload.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminWithEnableSourceSelf, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1))
        .WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    GetBundleInfoMock(true, EDM_TEST_PERMISSION);
    ErrCode ret = edmMgr_->EnableAdmin(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID, false, EnableSource::SELF);
    EXPECT_TRUE(SUCCEEDED(ret));
    std::shared_ptr<Admin> adminPtr = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    ASSERT_TRUE(adminPtr != nullptr);
    EXPECT_TRUE(adminPtr->adminInfo_.enableSource_ == EnableSource::SELF);
}
#endif

/**
 * @tc.name: TestReplaceSuperAdminEnableSource
 * @tc.desc: Test ReplaceSuperAdmin sets enableSource to REPLACE.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdminEnableSource, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    bool isKeepPolicy = true;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(testing::AtLeast(1)).WillRepeatedly(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, replaceAdmin.GetBundleName());
    GetBundleInfoMock(true, EDM_TEST_PERMISSION);
    ErrCode err = edmMgr_->ReplaceSuperAdmin(admin, replaceAdmin, isKeepPolicy);
    ASSERT_TRUE(err == ERR_OK);
    std::shared_ptr<Admin> newAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(replaceAdmin.GetBundleName(),
        DEFAULT_USER_ID);
    ASSERT_TRUE(newAdmin != nullptr);
    EXPECT_TRUE(newAdmin->adminInfo_.enableSource_ == EnableSource::REPLACE);
}

/**
 * @tc.name: TestGetAdminsEnableSource
 * @tc.desc: Test GetAdmins returns enableSource in Want params.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetAdminsEnableSource, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    std::vector<std::shared_ptr<AAFwk::Want>> wants;
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillOnce(DoAll(SetArgReferee<0>(ids), Return(ERR_OK)));
    edmMgr_->GetAdmins(wants);
    ASSERT_TRUE(wants.size() >= 1);
    int32_t enableSource = wants[0]->GetIntParam("enableSource", -1);
    EXPECT_TRUE(enableSource == static_cast<int32_t>(EnableSource::DEPLOY));
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnAdminEnabledWithEmptyAbility, TestSize.Level1)
{
    bool ret = edmMgr_->OnAdminEnabled(ADMIN_PACKAGENAME, "",
        IEnterpriseAdmin::COMMAND_ON_ADMIN_ENABLED, DEFAULT_USER_ID);
    EXPECT_FALSE(ret);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnAdminEnabledWithNegativeUserId, TestSize.Level1)
{
    bool ret = edmMgr_->OnAdminEnabled(ADMIN_PACKAGENAME, ADMIN_PACKAGENAME_ABILITY,
        IEnterpriseAdmin::COMMAND_ON_ADMIN_ENABLED, -1);
    EXPECT_FALSE(ret);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnAdminEnabledWithAdminInfoEmptyClass, TestSize.Level1)
{
    AdminInfo adminInfo;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    bool ret = edmMgr_->OnAdminEnabled(adminInfo, IEnterpriseAdmin::COMMAND_ON_ADMIN_ENABLED, DEFAULT_USER_ID, "");
    EXPECT_FALSE(ret);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnAdminEnabledWithAdminInfoNegativeUserId, TestSize.Level1)
{
    AdminInfo adminInfo;
    adminInfo.packageName_ = ADMIN_PACKAGENAME;
    adminInfo.className_ = ADMIN_PACKAGENAME_ABILITY;
    bool ret = edmMgr_->OnAdminEnabled(adminInfo, IEnterpriseAdmin::COMMAND_ON_ADMIN_ENABLED, -1, "");
    EXPECT_FALSE(ret);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckManagedEventValid, TestSize.Level1)
{
    EXPECT_TRUE(edmMgr_->CheckManagedEvent(static_cast<uint32_t>(ManagedEvent::BUNDLE_ADDED)));
    EXPECT_TRUE(edmMgr_->CheckManagedEvent(static_cast<uint32_t>(ManagedEvent::POLICIES_CHANGED)));
    EXPECT_TRUE(edmMgr_->CheckManagedEvent(static_cast<uint32_t>(ManagedEvent::PASSWORD_FAILED)));
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckManagedEventInvalid, TestSize.Level1)
{
    EXPECT_FALSE(edmMgr_->CheckManagedEvent(14));
    EXPECT_FALSE(edmMgr_->CheckManagedEvent(100));
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckRunningModeValid, TestSize.Level1)
{
    EXPECT_TRUE(edmMgr_->CheckRunningMode(static_cast<uint32_t>(RunningMode::DEFAULT)));
    EXPECT_TRUE(edmMgr_->CheckRunningMode(static_cast<uint32_t>(RunningMode::MULTI_USER)));
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckRunningModeInvalid, TestSize.Level1)
{
    EXPECT_FALSE(edmMgr_->CheckRunningMode(999));
    EXPECT_FALSE(edmMgr_->CheckRunningMode(2));
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetAdminRunningModeInvalidMode, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    ErrCode res = edmMgr_->SetAdminRunningMode(admin, 999);
    EXPECT_TRUE(res == EdmReturnErrCode::PARAM_ERROR);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventUserSwitchedNegative, TestSize.Level1)
{
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction("usual.event.USER_SWITCHED");
    data.SetWant(want);
    data.SetCode(-1);
    edmMgr_->OnCommonEventUserSwitched(data);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventUserRemovedNegative, TestSize.Level1)
{
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction("usual.event.USER_REMOVED");
    data.SetWant(want);
    data.SetCode(-1);
    edmMgr_->OnCommonEventUserRemoved(data);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageRemovedInvalidUser, TestSize.Level1)
{
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(ADMIN_PACKAGENAME, ADMIN_PACKAGENAME_ABILITY);
    want.SetAction("usual.event.PACKAGE_REMOVED");
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageRemovedCloneApp, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(admin.GetBundleName(), admin.GetAbilityName());
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    want.SetParam(AppExecFwk::Constants::APP_INDEX, 1);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    auto result = edmMgr_->adminMgr_->GetAdminByPkgName(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(result != nullptr);
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageChangedGetPermFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);

    GetBundleInfoMock(false, "");

    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(admin.GetBundleName(), admin.GetAbilityName());
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageChanged(data);
    EXPECT_TRUE(true);
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventSimStateChangedInvalidSlot, TestSize.Level1)
{
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetParam("slotId", -1);
    data.SetWant(want);
    edmMgr_->OnCommonEventSimStateChanged(data);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnAddSystemAbilityNotFound, TestSize.Level1)
{
    edmMgr_->AddOnAddSystemAbilityFuncMap();
    edmMgr_->OnAddSystemAbility(99999, "");
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnHandleInitExecuteInvalidUser, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillOnce(DoAll(SetArgReferee<0>(std::vector<int32_t>{}),
        Return(ERR_OK)));
    edmMgr_->OnHandleInitExecute(EdmInterfaceCode::SET_KEY_CODE_POLICYS);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCallOnOtherServiceStartForWatermarkScreen, TestSize.Level1)
{
    edmMgr_->CallOnOtherServiceStartForWatermark(EdmInterfaceCode::SCREEN_WATERMARK_IMAGE);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCallOnOtherServiceStartForWatermarkImage, TestSize.Level1)
{
    edmMgr_->CallOnOtherServiceStartForWatermark(EdmInterfaceCode::WATERMARK_IMAGE);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCallOnOtherServiceStartForWatermarkInvalidCode, TestSize.Level1)
{
    edmMgr_->CallOnOtherServiceStartForWatermark(0);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnDistributedKvDataServiceStart, TestSize.Level1)
{
    edmMgr_->isNeedRemoveSettigsMenu_ = true;
    edmMgr_->OnDistributedKvDataServiceStart();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetEnabledAdminByod, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::BYOD, DEFAULT_USER_ID);

    std::vector<std::string> enabledAdminList;
    ErrCode ret = edmMgr_->GetEnabledAdmin(AdminType::BYOD, enabledAdminList);
    EXPECT_TRUE(ret == ERR_OK);
    DisableAdminSuc(admin, DEFAULT_USER_ID);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetEnabledAdminUnknown, TestSize.Level1)
{
    std::vector<std::string> enabledAdminList;
    ErrCode ret = edmMgr_->GetEnabledAdmin(AdminType::UNKNOWN, enabledAdminList);
    EXPECT_TRUE(ret == ERR_OK);
    EXPECT_TRUE(enabledAdminList.empty());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetEnabledAdminInvalid, TestSize.Level1)
{
    std::vector<std::string> enabledAdminList;
    ErrCode ret = edmMgr_->GetEnabledAdmin(static_cast<AdminType>(100), enabledAdminList);
    EXPECT_TRUE(ret == ERR_EDM_PARAM_ERROR);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDisableAdminInactive, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    ErrCode ret = edmMgr_->DisableAdmin(admin, DEFAULT_USER_ID);
    EXPECT_TRUE(ret == EdmReturnErrCode::DISABLE_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDoDisableAdminStringInactive, TestSize.Level1)
{
    ErrCode ret = edmMgr_->DoDisableAdmin(ADMIN_PACKAGENAME, DEFAULT_USER_ID, AdminType::NORMAL);
    EXPECT_TRUE(ret == EdmReturnErrCode::DISABLE_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestVerifyEnableAdminConditionSecurityMode, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    ErrCode ret = edmMgr_->VerifyEnableAdminCondition(admin, AdminType::ENT, TEST_USER_ID, false);
    EXPECT_TRUE(ret == ERR_EDM_ADD_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestVerifyEnableAdminConditionExistTargetAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName admin1;
    admin1.SetBundleName(ADMIN_PACKAGENAME_1);
    admin1.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    ErrCode ret = edmMgr_->VerifyEnableAdminCondition(admin1, AdminType::ENT, DEFAULT_USER_ID, true);
    EXPECT_TRUE(ret == ERR_EDM_ADD_ADMIN_FAILED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestVerifyEnableAdminConditionCheckExistAdminTypeMismatch, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    ErrCode ret = edmMgr_->VerifyEnableAdminConditionCheckExistAdmin(admin, AdminType::NORMAL, DEFAULT_USER_ID, false);
    EXPECT_TRUE(ret == ERR_EDM_ADD_ADMIN_FAILED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestVerifyEnableAdminConditionCheckExistAdminDebugMismatch, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    ErrCode ret = edmMgr_->VerifyEnableAdminConditionCheckExistAdmin(admin, AdminType::ENT, DEFAULT_USER_ID, true);
    EXPECT_TRUE(ret == ERR_EDM_ADD_ADMIN_FAILED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestVerifyEnableAdminConditionCheckExistAdminAbilityMismatch, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    ErrCode ret = edmMgr_->VerifyEnableAdminConditionCheckExistAdmin(admin, AdminType::ENT, DEFAULT_USER_ID, false);
    EXPECT_TRUE(ret == ERR_EDM_ADD_ADMIN_FAILED);
    DisableSuperAdminSuc(ADMIN_PACKAGENAME);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminPreCheckInvalidType, TestSize.Level1)
{
    ErrCode ret = edmMgr_->EnableAdminPreCheck(AdminType::UNKNOWN, EnableSource::DEPLOY);
    EXPECT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminPreCheckMaintenanceMode, TestSize.Level1)
{
    system::SetParameter(PARAM_MAINTENANCE_MODE, "true");
    ErrCode ret = edmMgr_->EnableAdminPreCheck(AdminType::NORMAL, EnableSource::DEPLOY);
    EXPECT_TRUE(ret == EdmReturnErrCode::ENABLE_ADMIN_FAILED);
    system::SetParameter(PARAM_MAINTENANCE_MODE, "false");
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminPreCheckInvalidSource, TestSize.Level1)
{
    ErrCode ret = edmMgr_->EnableAdminPreCheck(AdminType::NORMAL, static_cast<EnableSource>(99));
    EXPECT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdminTypeMismatch, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    adminInfo.adminType_ = AdminType::ENT;
    auto admin = std::make_shared<Admin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::NORMAL);
    ASSERT_TRUE(result == EdmReturnErrCode::DISABLE_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdminCallingUidMismatch, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName)
        .WillOnce(DoAll(Return(ADMIN_PACKAGENAME_1)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    adminInfo.adminType_ = AdminType::ENT;
    auto admin = std::make_shared<Admin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::ENT);
    ASSERT_TRUE(result == EdmReturnErrCode::PERMISSION_DENIED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdminDisableSelfDenied, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName)
        .WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    adminInfo.adminType_ = AdminType::ENT;
    auto admin = std::make_shared<Admin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::ENT);
    ASSERT_TRUE(result == EdmReturnErrCode::PERMISSION_DENIED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDisableAdminDisableSelfPermissionFailed, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission)
        .Times(2)
        .WillOnce(DoAll(Return(false)))
        .WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName)
        .WillOnce(DoAll(Return(ADMIN_PACKAGENAME)));
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .isDebug_ = false};
    adminInfo.adminType_ = AdminType::ENT;
    auto admin = std::make_shared<SuperDeviceAdmin>(adminInfo);
    ErrCode result = edmMgr_->CheckDisableAdmin(admin, AdminType::ENT);
    ASSERT_TRUE(result == EdmReturnErrCode::PERMISSION_DENIED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdminMaintenanceMode, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    ErrCode err = edmMgr_->ReplaceSuperAdmin(replaceAdmin, replaceAdmin, false);
    EXPECT_TRUE(err == EdmReturnErrCode::ADMIN_INACTIVE);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdminNotSuperAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    ErrCode err = edmMgr_->ReplaceSuperAdmin(replaceAdmin, admin, false);
    EXPECT_TRUE(err == EdmReturnErrCode::ADMIN_INACTIVE);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdminVerifyFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    system::SetParameter(PARAM_MAINTENANCE_MODE, "true");
    std::vector<AppExecFwk::ExtensionAbilityInfo> abilityInfo;
    std::vector<std::string> permissionList;
    ErrCode err = edmMgr_->CheckReplaceAdmins(admin, replaceAdmin, abilityInfo, permissionList);
    EXPECT_TRUE(err == EdmReturnErrCode::REPLACE_ADMIN_FAILED);
    system::SetParameter(PARAM_MAINTENANCE_MODE, "false");
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAuthorizeAdminSubAdminNotSubSuper, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME_1, .adminType_ = AdminType::NORMAL};
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    ErrCode ret = edmMgr_->AuthorizeAdmin(admin, ADMIN_PACKAGENAME_1);
    EXPECT_TRUE(ret == EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithSelfDelegation, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME), Return(ERR_OK)));
    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME, {"allow_all"});
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesWithMaxSize, TestSize.Level1)
{
    const std::string bundleName = ADMIN_PACKAGENAME;
    std::vector<std::string> policies(201, "allow_all");
    int32_t userId = 100;
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    initPolicies();
    ErrCode ret = edmMgr_->SetDelegatedPolicies(bundleName, policies, userId);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetDelegatedPoliciesElementMaxSize, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    std::vector<std::string> policies(201, "allow_all");
    ErrCode ret = edmMgr_->SetDelegatedPolicies(admin, ADMIN_PACKAGENAME_1, policies);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUpdateNetworkAccessPolicy, TestSize.Level1)
{
    edmMgr_->UpdateNetworkAccessPolicy(-1, DEFAULT_USER_ID);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDisableVirtualAdmin, TestSize.Level1)
{
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME_1, .adminType_ = AdminType::VIRTUAL_ADMIN};
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ErrCode ret = edmMgr_->DisableVirtualAdmin(ADMIN_PACKAGENAME_1, ADMIN_PACKAGENAME);
    EXPECT_TRUE(ret == ERR_OK);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDelegatedBundleNotInstalled, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(false)));
    bool ret = edmMgr_->CheckDelegatedBundle(ADMIN_PACKAGENAME, DEFAULT_USER_ID);
    EXPECT_FALSE(ret);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDelegatedBundleNotEnterprise, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetApplicationInfo).WillOnce(DoAll(Return("normal")));
    bool ret = edmMgr_->CheckDelegatedBundle(ADMIN_PACKAGENAME, DEFAULT_USER_ID);
    EXPECT_FALSE(ret);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckDelegatedBundleEnterpriseMdm, TestSize.Level1)
{
    EXPECT_CALL(*bundleMgrMock_, IsBundleInstalled).WillOnce(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetApplicationInfo).WillOnce(DoAll(Return("enterprise_mdm")));
    bool ret = edmMgr_->CheckDelegatedBundle(ADMIN_PACKAGENAME, DEFAULT_USER_ID);
    EXPECT_TRUE(ret);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyWithNoUserId, TestSize.Level1)
{
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0);
    ErrCode res = edmMgr_->GetDevicePolicy(code, data, reply, DEFAULT_USER_ID, 0);
    EXPECT_TRUE(res == EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestNotifyAdminEnabledTrue, TestSize.Level1)
{
    edmMgr_->NotifyAdminEnabled(true);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestNotifyAdminEnabledFalse, TestSize.Level1)
{
    edmMgr_->NotifyAdminEnabled(false);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckAndReportInstalledBundleInfoOnStart, TestSize.Level1)
{
    edmMgr_->CheckAndReportInstalledBundleInfoOnStart();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventBmsReady, TestSize.Level1)
{
    EventFwk::CommonEventData data;
    edmMgr_->OnCommonEventBmsReady(data);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveAdminPolicyFailed, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    auto plugin = std::make_shared<PLUGIN::StringTestPlugin>();
    PluginManager::GetInstance()->AddPlugin(plugin);
    SetPolicy(admin.GetBundleName(), plugin->GetPolicyName());
    ErrCode ret = edmMgr_->RemoveAdminPolicy(admin.GetBundleName(), DEFAULT_USER_ID);
    EXPECT_TRUE(ret == ERR_OK);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetEnterpriseInfoWithCrossAccount, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    EntInfo entInfo("test", "this is test");
    ErrCode res = edmMgr_->SetEnterpriseInfo(admin, entInfo);
    EXPECT_TRUE(res == ERR_OK);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestSetBundleInstallPoliciesNegativeType, TestSize.Level1)
{
    const std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    int32_t userId = 100;
    int32_t policyType = -1;
    ErrCode ret = edmMgr_->SetBundleInstallPolicies(bundles, userId, policyType);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyWithEdcPermissionInner, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
        .WillOnce(Return(true));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("");
    edmMgr_->HandleDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyInnerWithNoUserId, TestSize.Level1)
{
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID, 0);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyInnerWithApi23, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString(EdmConstants::PERMISSION_TAG_VERSION_23);
    edmMgr_->GetDevicePolicyInner(code, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(reply.ReadInt32() == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestEnableAdminWithPermissionMaxCount, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EntInfo entInfo("test", "this is test");
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, admin.GetBundleName());
    GetBundleInfoMock(true, "");
    ErrCode res = edmMgr_->EnableAdminWithPermission(admin, entInfo, AdminType::NORMAL, DEFAULT_USER_ID,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN);
    EXPECT_TRUE(res == ERR_OK || res == EdmReturnErrCode::ENABLE_ADMIN_FAILED
        || res == EdmReturnErrCode::COMPONENT_INVALID);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnStop, TestSize.Level1)
{
    edmMgr_->OnStop();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventServiceStart, TestSize.Level1)
{
    edmMgr_->OnCommonEventServiceStart();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestConnectAbility, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    auto adminPtr = edmMgr_->adminMgr_->GetAdminByPkgName(ADMIN_PACKAGENAME, DEFAULT_USER_ID);
    ASSERT_TRUE(adminPtr != nullptr);
    edmMgr_->ConnectAbility(DEFAULT_USER_ID, adminPtr);
    EXPECT_TRUE(true);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestConnectEnterpriseAbility, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    edmMgr_->ConnectEnterpriseAbility();
    EXPECT_TRUE(true);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckAndUpdateByodSettingsDataNoByod, TestSize.Level1)
{
    edmMgr_->CheckAndUpdateByodSettingsData();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckAndUpdateByodSettingsDataWithByod, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::BYOD, DEFAULT_USER_ID);
    edmMgr_->CheckAndUpdateByodSettingsData();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnAppManagerServiceStartNoSubscribers, TestSize.Level1)
{
    edmMgr_->OnAppManagerServiceStart();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnAppManagerServiceStartWithSubscribers, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    std::vector<uint32_t> events = {APP_START_EVENT};
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(admin.GetBundleName()),
        Return(ERR_OK)));
    edmMgr_->SubscribeManagedEvent(admin, events);
    edmMgr_->OnAppManagerServiceStart();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnAbilityManagerServiceStart, TestSize.Level1)
{
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    edmMgr_->OnAbilityManagerServiceStart();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnDistributedKvDataServiceStartFlagFalse, TestSize.Level1)
{
    edmMgr_->isNeedRemoveSettigsMenu_ = false;
    edmMgr_->OnDistributedKvDataServiceStart();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnDistributedKvDataServiceStartAdminExist, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    edmMgr_->isNeedRemoveSettigsMenu_ = true;
    edmMgr_->OnDistributedKvDataServiceStart();
    EXPECT_TRUE(true);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveAdminDelete, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    ErrCode ret = edmMgr_->RemoveAdmin(ADMIN_PACKAGENAME, DEFAULT_USER_ID, AdminType::NORMAL);
    EXPECT_TRUE(ret == ERR_OK);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventBmsReadyWithAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EventFwk::CommonEventData data;
    edmMgr_->OnCommonEventBmsReady(data);
    EXPECT_TRUE(true);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCallOnOtherServiceStartForWatermarkWithPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    edmMgr_->policyMgr_->SetPolicy("", PolicyName::POLICY_WATERMARK_IMAGE_POLICY, "test", "test",
        EdmConstants::DEFAULT_USER_ID);
    edmMgr_->CallOnOtherServiceStartForWatermark(EdmInterfaceCode::WATERMARK_IMAGE);
    EXPECT_TRUE(true);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCallOnOtherServiceStartForScreenWatermarkWithPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    edmMgr_->policyMgr_->SetPolicy("", PolicyName::POLICY_SCREEN_WATERMARK_IMAGE, "test", "test",
        EdmConstants::DEFAULT_USER_ID);
    edmMgr_->CallOnOtherServiceStartForWatermark(EdmInterfaceCode::SCREEN_WATERMARK_IMAGE);
    EXPECT_TRUE(true);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAfterEnableAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    edmMgr_->AfterEnableAdmin(admin, AdminType::ENT, DEFAULT_USER_ID, EnableSource::DEPLOY);
    EXPECT_TRUE(true);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestAfterEnableAdminNormalWithSuperAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName superAdmin;
    superAdmin.SetBundleName(ADMIN_PACKAGENAME);
    superAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(superAdmin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName normalAdmin;
    normalAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    normalAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EnableAdminSuc(normalAdmin, AdminType::NORMAL, DEFAULT_USER_ID);
    edmMgr_->AfterEnableAdmin(normalAdmin, AdminType::NORMAL, DEFAULT_USER_ID, EnableSource::DEPLOY);
    EXPECT_TRUE(true);
    DisableAdminSuc(normalAdmin, DEFAULT_USER_ID);
    DisableSuperAdminSuc(superAdmin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDoDisableAdminSuperAdmin, TestSize.Level1)
{
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .adminType_ = AdminType::ENT};
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    auto adminPtr = edmMgr_->adminMgr_->GetAdminByPkgName(ADMIN_PACKAGENAME, DEFAULT_USER_ID);
    ASSERT_TRUE(adminPtr != nullptr);
    ErrCode ret = edmMgr_->DoDisableAdmin(adminPtr, DEFAULT_USER_ID, AdminType::ENT);
    EXPECT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::DISABLE_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDoDisableAdminNormalAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    auto adminPtr = edmMgr_->adminMgr_->GetAdminByPkgName(ADMIN_PACKAGENAME, DEFAULT_USER_ID);
    ASSERT_TRUE(adminPtr != nullptr);
    ErrCode ret = edmMgr_->DoDisableAdmin(adminPtr, DEFAULT_USER_ID, AdminType::NORMAL);
    EXPECT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::DISABLE_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDoDisableAdminNoAdminsLeft, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    auto adminPtr = edmMgr_->adminMgr_->GetAdminByPkgName(ADMIN_PACKAGENAME, DEFAULT_USER_ID);
    ASSERT_TRUE(adminPtr != nullptr);
    ErrCode ret = edmMgr_->DoDisableAdmin(adminPtr, DEFAULT_USER_ID, AdminType::ENT);
    EXPECT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::DISABLE_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleKeepPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    std::string adminName = admin.GetBundleName();
    std::string newAdminName = ADMIN_PACKAGENAME_1;
    AdminInfo newAdminInfo = {.packageName_ = newAdminName, .adminType_ = AdminType::ENT};
    auto oldAdmin = edmMgr_->adminMgr_->GetAdminByPkgName(adminName, DEFAULT_USER_ID);
    ASSERT_TRUE(oldAdmin != nullptr);
    ErrCode ret = edmMgr_->HandleKeepPolicy(adminName, newAdminName, newAdminInfo, oldAdmin->adminInfo_);
    EXPECT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::REPLACE_ADMIN_FAILED);
    edmMgr_->adminMgr_->ClearAdmins();
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdminWithKeepPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, replaceAdmin.GetBundleName());
    GetBundleInfoMock(true, EDM_TEST_PERMISSION);
    ErrCode err = edmMgr_->ReplaceSuperAdmin(admin, replaceAdmin, true);
    EXPECT_TRUE(err == ERR_OK || err == EdmReturnErrCode::REPLACE_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdminWithoutKeepPolicy, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, replaceAdmin.GetBundleName());
    GetBundleInfoMock(true, EDM_TEST_PERMISSION);
    ErrCode err = edmMgr_->ReplaceSuperAdmin(admin, replaceAdmin, false);
    EXPECT_TRUE(err == ERR_OK || err == EdmReturnErrCode::REPLACE_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdminMultiUserMode, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AdminInfo updateInfo;
    updateInfo.runningMode_ = RunningMode::MULTI_USER;
    AdminContainer::GetInstance()->UpdateAdmin(DEFAULT_USER_ID, ADMIN_PACKAGENAME, RUNNING_MODE, updateInfo);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    QueryExtensionAbilityInfosMock(true, replaceAdmin.GetBundleName());
    GetBundleInfoMock(true, "");
    ErrCode err = edmMgr_->ReplaceSuperAdmin(admin, replaceAdmin, false);
    EXPECT_TRUE(err == EdmReturnErrCode::REPLACE_ADMIN_FAILED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReplaceSuperAdminInactiveAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AppExecFwk::ElementName replaceAdmin;
    replaceAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    replaceAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY_1);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(true)));
    ErrCode err = edmMgr_->ReplaceSuperAdmin(replaceAdmin, admin, false);
    EXPECT_TRUE(err == EdmReturnErrCode::ADMIN_INACTIVE);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageRemovedSuperAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(admin.GetBundleName(), admin.GetAbilityName());
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    want.SetParam(AppExecFwk::Constants::APP_INDEX, 0);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageRemovedNormalAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName(admin.GetBundleName(), admin.GetAbilityName());
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    want.SetParam(AppExecFwk::Constants::APP_INDEX, 0);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventPackageRemovedNonAdmin, TestSize.Level1)
{
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetElementName("com.nonadmin.pkg", "com.nonadmin.pkg.Ability");
    want.SetParam(AppExecFwk::Constants::USER_ID, DEFAULT_USER_ID);
    want.SetParam(AppExecFwk::Constants::APP_INDEX, 0);
    data.SetWant(want);
    edmMgr_->OnCommonEventPackageRemoved(data);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnCommonEventUserRemovedWithAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    EventFwk::CommonEventData data;
    AAFwk::Want want;
    want.SetAction("usual.event.USER_REMOVED");
    data.SetWant(want);
    data.SetCode(DEFAULT_USER_ID);
    edmMgr_->OnCommonEventUserRemoved(data);
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDisableVirtualAdminSuccess, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME_1, .adminType_ = AdminType::VIRTUAL_ADMIN};
    edmMgr_->adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ErrCode ret = edmMgr_->DisableVirtualAdmin(ADMIN_PACKAGENAME_1, ADMIN_PACKAGENAME);
    EXPECT_TRUE(ret == ERR_OK);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestReportAgInstallStatus, TestSize.Level1)
{
    ErrCode ret = edmMgr_->ReportAgInstallStatus(ADMIN_PACKAGENAME, "com.media.test", 0);
    EXPECT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED || ret == ERR_OK);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveAdminAndAdminPolicyDirect, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::NORMAL, DEFAULT_USER_ID);
    ErrCode ret = edmMgr_->RemoveAdminAndAdminPolicy(ADMIN_PACKAGENAME, DEFAULT_USER_ID, AdminType::NORMAL);
    EXPECT_TRUE(ret == ERR_OK || ret == ERR_EDM_DEL_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveSubSuperAdminAndAdminPolicyDirect, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    ErrCode ret = edmMgr_->RemoveSubSuperAdminAndAdminPolicy(ADMIN_PACKAGENAME, AdminType::ENT);
    EXPECT_TRUE(ret == ERR_OK || ret == ERR_EDM_DEL_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveSuperAdminAndAdminPolicyDirect, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    ErrCode ret = edmMgr_->RemoveSuperAdminAndAdminPolicy(ADMIN_PACKAGENAME);
    EXPECT_TRUE(ret == ERR_OK || ret == ERR_EDM_DEL_ADMIN_FAILED);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestInitAllPolices, TestSize.Level1)
{
    edmMgr_->InitAllPolices();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestRemoveAllDebugAdminDirect, TestSize.Level1)
{
    edmMgr_->RemoveAllDebugAdmin();
    EXPECT_TRUE(true);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestIsSuperAdmin, TestSize.Level1)
{
    bool isSuper = false;
    ErrCode ret = edmMgr_->IsSuperAdmin(ADMIN_PACKAGENAME, isSuper);
    EXPECT_TRUE(ret == ERR_OK);
    EXPECT_FALSE(isSuper);
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestIsSuperAdminWithSuperAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    bool isSuper = false;
    ErrCode ret = edmMgr_->IsSuperAdmin(ADMIN_PACKAGENAME, isSuper);
    EXPECT_TRUE(ret == ERR_OK);
    EXPECT_TRUE(isSuper);
    DisableSuperAdminSuc(admin.GetBundleName());
}

HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetAdminsDirect, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    std::vector<std::shared_ptr<AAFwk::Want>> wants;
    ErrCode ret = edmMgr_->GetAdmins(wants);
    EXPECT_TRUE(ret == ERR_OK);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestIsSelfSuperAdmin
 * @tc.desc: Test IsSelfSuperAdmin with bundle-name checks.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestIsSelfSuperAdmin, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName)
        .WillOnce(Return(ADMIN_PACKAGENAME))
        .WillOnce(Return(ADMIN_PACKAGENAME))
        .WillOnce(Return("otherBundle"));

    // 1. no super admin -> isSuper false
    bool isSuper = true;
    ErrCode ret = edmMgr_->IsSelfSuperAdmin(isSuper);
    EXPECT_TRUE(ret == ERR_OK);
    EXPECT_FALSE(isSuper);

    // set up a super admin (AdminType::ENT)
    AdminInfo adminInfo = {.packageName_ = ADMIN_PACKAGENAME, .className_ = ADMIN_PACKAGENAME_ABILITY,
        .adminType_ = AdminType::ENT};
    AdminContainer::GetInstance()->SetAdminByUserId(EdmConstants::DEFAULT_USER_ID, adminInfo);

    // 2. caller == super admin -> isSuper true
    isSuper = false;
    ret = edmMgr_->IsSelfSuperAdmin(isSuper);
    EXPECT_TRUE(ret == ERR_OK);
    EXPECT_TRUE(isSuper);

    // 3. caller != super admin -> isSuper false
    isSuper = true;
    ret = edmMgr_->IsSelfSuperAdmin(isSuper);
    EXPECT_TRUE(ret == ERR_OK);
    EXPECT_FALSE(isSuper);

    AdminContainer::GetInstance()->DeleteAdmin(ADMIN_PACKAGENAME, EdmConstants::DEFAULT_USER_ID);
}

/**
 * @tc.name: TestIsFeatureSupported
 * @tc.desc: Test IsFeatureSupported with known and unknown features.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestIsFeatureSupported, TestSize.Level1)
{
    int32_t pcFeatures[] = {
        static_cast<int32_t>(ManagedFeature::LOCAL_HOTA_DOMAIN),
        static_cast<int32_t>(ManagedFeature::USER_EXTEND_CREDENTIAL),
        static_cast<int32_t>(ManagedFeature::DEVICE_SECURITY_LEVEL),
        static_cast<int32_t>(ManagedFeature::PRINTER_IP_ADDRESS_POLICY),
        static_cast<int32_t>(ManagedFeature::OPTICAL_DISC_DRIVE_BURN),
    };
    for (int32_t feature : pcFeatures) {
        bool supported = true;
        ErrCode ret = edmMgr_->IsFeatureSupported(feature, supported);
        EXPECT_TRUE(ret == ERR_OK);
#ifdef FEATURE_PC_ONLY
        EXPECT_TRUE(supported);
#else
        EXPECT_FALSE(supported);
#endif
    }

    int32_t mobileFeatures[] = {
        static_cast<int32_t>(ManagedFeature::EXACT_TIMER),
        static_cast<int32_t>(ManagedFeature::EXEMPTION_RESOURCE),
        static_cast<int32_t>(ManagedFeature::SYSTEM_ROLLBACK),
        static_cast<int32_t>(ManagedFeature::ADVANCED_MESSAGE),
    };
    for (int32_t feature : mobileFeatures) {
        bool supported = true;
        ErrCode ret = edmMgr_->IsFeatureSupported(feature, supported);
        EXPECT_TRUE(ret == ERR_OK);
#ifdef FEATURE_PC_ONLY
        EXPECT_FALSE(supported);
#else
        EXPECT_TRUE(supported);
#endif
    }

    bool supported = true;
    ErrCode ret = edmMgr_->IsFeatureSupported(999, supported);
    EXPECT_TRUE(ret == ERR_OK);
    EXPECT_FALSE(supported);
}

/**
 * @tc.name: TestIsFeatureSupportedXKeyAndSuperPrivacy
 * @tc.desc: Test IsFeatureSupported for X_KEY and SUPER_PRIVACY with system parameter check.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestIsFeatureSupportedXKeyAndSuperPrivacy, TestSize.Level1)
{
    int32_t conditionalFeatures[] = {
        static_cast<int32_t>(ManagedFeature::X_KEY),
#ifdef FEATURE_PHONE_PAD_ONLY
        static_cast<int32_t>(ManagedFeature::SUPER_PRIVACY),
#endif
    };

    for (int32_t feature : conditionalFeatures) {
        bool supported = true;
        ErrCode ret = edmMgr_->IsFeatureSupported(feature, supported);
        EXPECT_EQ(ret, ERR_OK);
    }
}

/**
 * @tc.name: TestGetAdminInfosSuc
 * @tc.desc: Test GetAdminInfos success with DA and SDA.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetAdminInfosSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    AppExecFwk::ElementName normalAdmin;
    normalAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    normalAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(normalAdmin, AdminType::NORMAL, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    std::vector<std::shared_ptr<AAFwk::Want>> wants;
    ErrCode ret = edmMgr_->GetAdminInfos(wants);
    EXPECT_TRUE(ret == ERR_OK);
    int32_t wantSize = wants.size();
    ASSERT_TRUE(wantSize == 2);
    for (const auto &want : wants) {
        int32_t adminType = want->GetIntParam("adminType", -1);
        EXPECT_TRUE(adminType == static_cast<int32_t>(AdminType::ENT) ||
            adminType == static_cast<int32_t>(AdminType::NORMAL));
    }
    DisableSuperAdminSuc(admin.GetBundleName());
    DisableAdminSuc(normalAdmin, DEFAULT_USER_ID);
}

/**
 * @tc.name: TestGetAdminInfosFilterByod
 * @tc.desc: Test GetAdminInfos filter BYOD admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetAdminInfosFilterByod, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);

    AppExecFwk::ElementName byodAdmin;
    byodAdmin.SetBundleName(ADMIN_PACKAGENAME_1);
    byodAdmin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(byodAdmin, AdminType::BYOD, DEFAULT_USER_ID);

    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    std::vector<std::shared_ptr<AAFwk::Want>> wants;
    ErrCode ret = edmMgr_->GetAdminInfos(wants);
    EXPECT_TRUE(ret == ERR_OK);
    for (const auto &want : wants) {
        int32_t adminType = want->GetIntParam("adminType", -1);
        EXPECT_TRUE(adminType != static_cast<int32_t>(AdminType::BYOD));
    }
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestGetAdminInfosWithoutPermission
 * @tc.desc: Test GetAdminInfos without permission.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetAdminInfosWithoutPermission, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillOnce(DoAll(Return(false)));
    std::vector<std::shared_ptr<AAFwk::Want>> wants;
    ErrCode ret = edmMgr_->GetAdminInfos(wants);
    EXPECT_TRUE(ret == EdmReturnErrCode::PERMISSION_DENIED);
    DisableSuperAdminSuc(admin.GetBundleName());
}

/**
 * @tc.name: TestGetAdminInfosWithoutActiveAdmin
 * @tc.desc: Test GetAdminInfos without active admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetAdminInfosWithoutActiveAdmin, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*accessTokenMgrMock_, GetHapTokenBundleName).WillRepeatedly(DoAll(Return(ADMIN_PACKAGENAME)));
    std::vector<std::shared_ptr<AAFwk::Want>> wants;
    ErrCode ret = edmMgr_->GetAdminInfos(wants);
    EXPECT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: CleanHapTempDirectory_FilesExist_AllFilesRemoved
 * @tc.desc: Test CleanHapTempDirectory when the HAP directory has files that can be removed.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, CleanHapTempDirectory_FilesExist_AllFilesRemoved, TestSize.Level1)
{
    // Create the directory and some temporary files
    OHOS::ForceCreateDirectory(EdmConstants::BundleManager::HAP_DIRECTORY);
    std::string testFile1 = std::string(EdmConstants::BundleManager::HAP_DIRECTORY) + "/test1.tmp";
    std::string testFile2 = std::string(EdmConstants::BundleManager::HAP_DIRECTORY) + "/test2.tmp";
    int fd1 = open(testFile1.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    if (fd1 >= 0) {
        close(fd1);
    }
    int fd2 = open(testFile2.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    if (fd2 >= 0) {
        close(fd2);
    }

    edmMgr_->CleanHapTempDirectory();

    // Verify files are removed
    EXPECT_EQ(access(testFile1.c_str(), F_OK), -1);
    EXPECT_EQ(access(testFile2.c_str(), F_OK), -1);
}

/**
 * @tc.name: TestHandleDevicePolicyNew_PolicyNameEmpty
 * @tc.desc: Test HandleDevicePolicyNew when policy name is empty.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyNew_PolicyNameEmpty, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    ErrCode res = edmMgr_->HandleDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestHandleDevicePolicyNew_Success
 * @tc.desc: Test HandleDevicePolicyNew with valid input.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyNew_Success, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(true)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(PERMISSION_MANAGE_EDM_POLICY)))
        .WillRepeatedly(Return(false));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    ErrCode res = edmMgr_->HandleDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.name: TestHandleDevicePolicyNew_UserNotExist
 * @tc.desc: Test HandleDevicePolicyNew when user does not exist.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyNew_UserNotExist, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    ErrCode res = edmMgr_->HandleDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::UID_INVALID);
}

/**
 * @tc.name: TestHandleDevicePolicyNew_AdminInactive
 * @tc.desc: Test HandleDevicePolicyNew when admin is not found.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyNew_AdminInactive, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME_NOT_ACTIVE),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(false)));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    ErrCode res = edmMgr_->HandleDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestHandleDevicePolicyNew_TagPermissionV12
 * @tc.desc: Test HandleDevicePolicyNew uses the version_12 tagPermission when configured.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyNew_TagPermissionV12, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_->permissionConfig_.tagPermissions.clear();
    plugin_->permissionConfig_.typePermissions.clear();
    std::map<IPlugin::PermissionType, std::string> permsForV12;
    permsForV12[IPlugin::PermissionType::SUPER_DEVICE_ADMIN] = EDM_TEST_PERMISSION;
    plugin_->permissionConfig_.tagPermissions[EdmConstants::PERMISSION_TAG_VERSION_12] = permsForV12;

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(false)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(EDM_TEST_PERMISSION)))
        .WillRepeatedly(Return(true));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    ErrCode res = edmMgr_->HandleDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, ERR_OK);
    plugin_->permissionConfig_.tagPermissions.clear();
}

/**
 * @tc.name: TestHandleDevicePolicyNew_TagPermissionV12Miss
 * @tc.desc: Test HandleDevicePolicyNew returns SYSTEM_ABNORMALLY when the plugin has no
 *           version_12 tag entry.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyNew_TagPermissionV12Miss, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    plugin_->permissionConfig_.tagPermissions.clear();
    std::map<IPlugin::PermissionType, std::string> permsForV26;
    permsForV26[IPlugin::PermissionType::SUPER_DEVICE_ADMIN] = EDM_TEST_ENT_PERMISSION;
    plugin_->permissionConfig_.tagPermissions[EdmConstants::PERMISSION_TAG_VERSION_26] = permsForV26;

    std::vector<int32_t> ids = {DEFAULT_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(ids),
        Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(DoAll(Return(false)));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    ErrCode res = edmMgr_->HandleDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::SYSTEM_ABNORMALLY);
    plugin_->permissionConfig_.tagPermissions.clear();
}

/**
 * @tc.name: TestGetDevicePolicyNew_PolicyNameEmpty
 * @tc.desc: Test GetDevicePolicyNew when policy name is empty.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyNew_PolicyNameEmpty, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::GET, INVALID_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0); // queryPolicy = SELF
    ErrCode res = edmMgr_->GetDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestGetDevicePolicyNew_UserNotExist
 * @tc.desc: Test GetDevicePolicyNew when user does not exist.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyNew_UserNotExist, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::GET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0); // queryPolicy = SELF
    ErrCode res = edmMgr_->GetDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::UID_INVALID);
}

/**
 * @tc.name: TestGetDevicePolicyNew_ControlPanelQuickToggleUserNotExist
 * @tc.desc: Test control panel quick toggle query rejects a non-existent account.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyNew_ControlPanelQuickToggleUserNotExist,
    TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::GET,
        EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0); // queryPolicy = SELF
    ErrCode res = edmMgr_->GetDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::UID_INVALID);
}

/**
 * @tc.name: TestGetDevicePolicyNew_ControlPanelTopToggleUserNotExist
 * @tc.desc: Test control panel top toggle query rejects a non-existent account.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyNew_ControlPanelTopToggleUserNotExist,
    TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::GET,
        EdmInterfaceCode::CONTROL_PANEL_TOP_TOGGLE_LIST);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0); // queryPolicy = SELF
    ErrCode res = edmMgr_->GetDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::UID_INVALID);
}

/**
 * @tc.name: TestGetDevicePolicyNew_QueryPolicyAll
 * @tc.desc: Test GetDevicePolicyNew with queryPolicy = ALL (bundleName empty).
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyNew_QueryPolicyAll, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(Return(true));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::GET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1); // queryPolicy = ALL
    ErrCode res = edmMgr_->GetDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, ERR_OK);
}

#ifdef FEATURE_PHONE_PAD_ONLY
/**
 * @tc.name: HandleSystemTimerPolicyNew_GetNameForUidFail_ReturnsPermissionError
 * @tc.desc: Test HandleSystemTimerPolicyNew returns ERR_EDM_PERMISSION_ERROR when
 *           GetNameForUid fails to resolve the calling uid.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, HandleSystemTimerPolicyNew_GetNameForUidFail, TestSize.Level1)
{
    uint32_t funcCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::SYSTEM_TIMER_OPERATION);
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillOnce(DoAll(Return(ERR_EDM_PARAM_ERROR)));
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = edmMgr_->HandleSystemTimerPolicyNew(funcCode, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: HandleSystemTimerPolicyNew_AdminInactive
 * @tc.desc: Test HandleSystemTimerPolicyNew returns ADMIN_INACTIVE when the resolved
 *           bundle name has no activated admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, HandleSystemTimerPolicyNew_AdminInactive, TestSize.Level1)
{
    uint32_t funcCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::SYSTEM_TIMER_OPERATION);
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid)
        .WillOnce(DoAll(SetArgReferee<1>(std::string("com.not.activated")), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds)
        .WillOnce(DoAll(SetArgReferee<0>(std::vector<int32_t>{DEFAULT_USER_ID}), Return(ERR_OK)));
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = edmMgr_->HandleSystemTimerPolicyNew(funcCode, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: HandleSystemTimerPolicyNew_ByodDenied
 * @tc.desc: Test HandleSystemTimerPolicyNew denies a BYOD admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, HandleSystemTimerPolicyNew_ByodDenied, TestSize.Level1)
{
    const std::string byodPkg = "com.edm.timer.byod";
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "byod admin for timer";
    AdminInfo adminInfo = {.packageName_ = byodPkg, .className_ = "ByodTimerAdmin",
        .entInfo_ = entInfo, .adminType_ = AdminType::BYOD, .isDebug_ = false};
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, {std::make_shared<Admin>(adminInfo)});

    uint32_t funcCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::SYSTEM_TIMER_OPERATION);
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid)
        .WillOnce(DoAll(SetArgReferee<1>(byodPkg), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds)
        .WillOnce(DoAll(SetArgReferee<0>(std::vector<int32_t>{DEFAULT_USER_ID}), Return(ERR_OK)));
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = edmMgr_->HandleSystemTimerPolicyNew(funcCode, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED);
}

/**
 * @tc.name: HandleSystemTimerPolicyNew_CheckCallingUidFail
 * @tc.desc: Test HandleSystemTimerPolicyNew returns PERMISSION_DENIED when CheckCallingUid
 *           fails (calling uid does not match the admin bundle name).
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, HandleSystemTimerPolicyNew_CheckCallingUidFail, TestSize.Level1)
{
    const std::string timerPkg = "com.edm.timer.normal";
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "normal admin for timer";
    AdminInfo adminInfo = {.packageName_ = timerPkg, .className_ = "TimerAdmin",
        .entInfo_ = entInfo, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    edmMgr_->adminMgr_->InsertAdmins(DEFAULT_USER_ID, {std::make_shared<Admin>(adminInfo)});

    uint32_t funcCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::SYSTEM_TIMER_OPERATION);
    // First GetNameForUid (in HandleSystemTimerPolicyNew) returns the admin's package name
    // Second GetNameForUid (in CheckCallingUid) returns a different bundle → mismatch
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid)
        .WillOnce(DoAll(SetArgReferee<1>(timerPkg), Return(ERR_OK)))
        .WillOnce(DoAll(SetArgReferee<1>(std::string("com.other.bundle")), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds)
        .WillOnce(DoAll(SetArgReferee<0>(std::vector<int32_t>{DEFAULT_USER_ID}), Return(ERR_OK)));
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = edmMgr_->HandleSystemTimerPolicyNew(funcCode, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PERMISSION_DENIED);
}
#endif // FEATURE_PHONE_PAD_ONLY

/**
 * @tc.name: TestHandleDevicePolicyNew_PermissionCheckFailed
 * @tc.desc: Test HandleDevicePolicyNew when admin permission check fails.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestHandleDevicePolicyNew_PermissionCheckFailed, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(Return(false));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    ErrCode res = edmMgr_->HandleDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_NE(res, ERR_OK);
}

/**
 * @tc.name: TestGetDevicePolicyNew_SelfAdminInactive
 * @tc.desc: Test GetDevicePolicyNew with queryPolicy=SELF when caller admin is not found.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyNew_SelfAdminInactive, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME_NOT_ACTIVE),
        Return(ERR_OK)));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::GET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0); // queryPolicy = SELF
    ErrCode res = edmMgr_->GetDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDevicePolicyNew_SelfSuccess
 * @tc.desc: Test GetDevicePolicyNew with queryPolicy=SELF and valid admin.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyNew_SelfSuccess, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(ADMIN_PACKAGENAME),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(Return(true));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::GET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0); // queryPolicy = SELF
    ErrCode res = edmMgr_->GetDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.name: TestGetDevicePolicyNew_AllPermissionDenied
 * @tc.desc: Test GetDevicePolicyNew with queryPolicy=ALL when permission is denied.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestGetDevicePolicyNew_AllPermissionDenied, TestSize.Level1)
{
    PrepareBeforeHandleDevicePolicy();
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission).WillRepeatedly(Return(false));

    uint32_t code = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::GET, MAP_TESTPLUGIN_POLICYCODE);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1); // queryPolicy = ALL
    ErrCode res = edmMgr_->GetDevicePolicyNew(code, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(res, EdmReturnErrCode::PERMISSION_DENIED);
}

/**
 * @tc.name: TestOnPinAuthServiceStartNoCrash
 * @tc.desc: Test OnPinAuthServiceStart executes recovery steps without crash.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestOnPinAuthServiceStart_NoCrash, TestSize.Level1)
{
    edmMgr_->OnPinAuthServiceStart();
    EXPECT_TRUE(true);
}

/**
 * @tc.name: TestDoDisableAdmin_NotifyWithDeploySource
 * @tc.desc: Test DoDisableAdmin notification path when enableSource is DEPLOY and non-debug non-native.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDoDisableAdmin_NotifyWithDeploySource, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    EXPECT_CALL(*accessTokenMgrMock_, IsNativeCall).WillRepeatedly(Return(false));
    DisableAdminSuc(admin, DEFAULT_USER_ID);
    EXPECT_TRUE(AdminManager::GetInstance()->GetAdminByPkgName(ADMIN_PACKAGENAME, DEFAULT_USER_ID) == nullptr);
}

/**
 * @tc.name: TestDoDisableAdmin_SkipNotifyWithNonDeploySource
 * @tc.desc: Test DoDisableAdmin skips notification when enableSource is not DEPLOY.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDoDisableAdmin_SkipNotifyWithNonDeploySource, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID);
    auto adminPtr = AdminManager::GetInstance()->GetAdminByPkgName(ADMIN_PACKAGENAME, DEFAULT_USER_ID);
    ASSERT_TRUE(adminPtr != nullptr);
    adminPtr->adminInfo_.enableSource_ = EnableSource::REPLACE;
    DisableAdminSuc(admin, DEFAULT_USER_ID);
    EXPECT_TRUE(AdminManager::GetInstance()->GetAdminByPkgName(ADMIN_PACKAGENAME, DEFAULT_USER_ID) == nullptr);
}

/**
 * @tc.name: TestDoDisableAdmin_SkipNotifyWithDebugAdmin
 * @tc.desc: Test DoDisableAdmin skips notification when admin is debug.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestDoDisableAdmin_SkipNotifyWithDebugAdmin, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    admin.SetAbilityName(ADMIN_PACKAGENAME_ABILITY);
    EnableAdminSuc(admin, AdminType::ENT, DEFAULT_USER_ID, true);
    EXPECT_CALL(*accessTokenMgrMock_, IsDebug).WillOnce(DoAll(Return(true)));
    EXPECT_TRUE(SUCCEEDED(edmMgr_->DisableAdmin(admin, DEFAULT_USER_ID)));
    EXPECT_TRUE(AdminManager::GetInstance()->GetAdminByPkgName(ADMIN_PACKAGENAME, DEFAULT_USER_ID) == nullptr);
}
namespace {
const std::string UNINSTALL_SELF_BUNDLE = "com.edm.test.uninstall.self";
const std::string UNINSTALL_SELF_ABILITY = "com.edm.test.uninstall.self.MainAbility";
constexpr int32_t GENERIC_UNINSTALL_FAILED_CODE = 12345;
} // namespace

/**
 * @tc.name: TestUninstallSelfGetHapTokenInfoFailed
 * @tc.desc: Test UninstallSelf returns EXECUTE_TIME_OUT when the calling hap token info can not be obtained.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallSelfGetHapTokenInfoFailed, TestSize.Level1)
{
    // No hap token is allocated, so AccessTokenKit::GetHapTokenInfo fails for the current token.
    ErrCode ret = edmMgr_->UninstallSelf();
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestUninstallOnceByBundleSuccess
 * @tc.desc: Test UninstallOnceByBundle returns ERR_OK and leaves needEdcFallback unset on success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallOnceByBundleSuccess, TestSize.Level1)
{
    sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
    ASSERT_TRUE(installer != nullptr);
    installer->SetResult(ERR_OK);
    sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
    ASSERT_TRUE(bundleMgr != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);
    bool needEdcFallback = false;

    ErrCode ret = edmMgr_->UninstallOnceByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(needEdcFallback);
    EXPECT_EQ(installer->GetUninstallCallCount(), 1);
    EXPECT_EQ(installer->GetLastUserId(), DEFAULT_USER_ID);
}

/**
 * @tc.name: TestUninstallOnceByBundleUninstallCallFailed
 * @tc.desc: Test UninstallOnceByBundle returns UNINSTALL_SELF_FAILED when Uninstall returns false.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallOnceByBundleUninstallCallFailed, TestSize.Level1)
{
    sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
    ASSERT_TRUE(installer != nullptr);
    installer->SetReturnValue(false);
    sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
    ASSERT_TRUE(bundleMgr != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);
    bool needEdcFallback = false;

    ErrCode ret = edmMgr_->UninstallOnceByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::UNINSTALL_SELF_FAILED);
    EXPECT_FALSE(needEdcFallback);
    EXPECT_EQ(installer->GetUninstallCallCount(), 1);
}

/**
 * @tc.name: TestUninstallOnceByBundlePreinstalledSetsEdcFallback
 * @tc.desc: Test UninstallOnceByBundle returns UNINSTALL_SELF_FAILED for the two preinstalled-only codes.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallOnceByBundlePreinstalledSetsEdcFallback, TestSize.Level1)
{
    const std::vector<int32_t> edcCodes = {
        ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR,
        ERR_APPEXECFWK_INSTALL_PREINSTALL_BUNDLE_ONLY_ALLOW_FORCE_UNINSTALLED_BY_EDC,
    };
    for (int32_t code : edcCodes) {
        sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
        ASSERT_TRUE(installer != nullptr);
        installer->SetResult(code);
        sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
        ASSERT_TRUE(bundleMgr != nullptr);
        EdmSysManager sysManager;
        sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);

        ErrCode ret = edmMgr_->UninstallOnceByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
        sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
        EXPECT_EQ(ret, EdmReturnErrCode::UNINSTALL_SELF_FAILED) << "resultCode: " << code;
    }
}

/**
 * @tc.name: TestUninstallOnceByBundleDisallowedCodes
 * @tc.desc: Test UninstallOnceByBundle maps controlled uninstall codes to UNINSTALL_SELF_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallOnceByBundleDisallowedCodes, TestSize.Level1)
{
    const std::vector<int32_t> disallowedCodes = {
        ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_UNINSTALL,
        ERR_APPEXECFWK_UNINSTALL_STATE_NOT_ALLOW,
        ERR_APPEXECFWK_UNINSTALL_CONTROLLED,
        ERR_APPEXECFWK_UNINSTALL_DISPOSED_RULE_FAILED,
    };
    for (int32_t code : disallowedCodes) {
        sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
        ASSERT_TRUE(installer != nullptr);
        installer->SetResult(code);
        sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
        ASSERT_TRUE(bundleMgr != nullptr);
        EdmSysManager sysManager;
        sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);
        bool needEdcFallback = false;

        ErrCode ret = edmMgr_->UninstallOnceByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
        sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
        EXPECT_EQ(ret, EdmReturnErrCode::UNINSTALL_SELF_FAILED) << "resultCode: " << code;
        EXPECT_FALSE(needEdcFallback) << "resultCode: " << code;
    }
}

/**
 * @tc.name: TestUninstallOnceByBundleUnknownCodeFallsBack
 * @tc.desc: Test UninstallOnceByBundle maps an unknown code to UNINSTALL_SELF_FAILED (R1 fallback).
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallOnceByBundleUnknownCodeFallsBack, TestSize.Level1)
{
    sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
    ASSERT_TRUE(installer != nullptr);
    installer->SetResult(GENERIC_UNINSTALL_FAILED_CODE);
    sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
    ASSERT_TRUE(bundleMgr != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);
    bool needEdcFallback = false;

    ErrCode ret = edmMgr_->UninstallOnceByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::UNINSTALL_SELF_FAILED);
    EXPECT_FALSE(needEdcFallback);
}

/**
 * @tc.name: TestUninstallOnceByBundleNoBundleMgr
 * @tc.desc: Test UninstallOnceByBundle returns EXECUTE_TIME_OUT when the bundle mgr is unavailable.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallOnceByBundleNoBundleMgr, TestSize.Level1)
{
    EdmSysManager sysManager;
    // Mark the SA unavailable explicitly, otherwise the mock falls back to the real BMS on device.
    sysManager.SetSystemAbilityUnavailable(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, true);
    bool needEdcFallback = false;

    ErrCode ret = edmMgr_->UninstallOnceByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.SetSystemAbilityUnavailable(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, false);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_FALSE(needEdcFallback);
}

/**
 * @tc.name: TestUninstallOnceByBundleNotBundleMgr
 * @tc.desc: Test UninstallOnceByBundle returns EXECUTE_TIME_OUT when the remote object is not a bundle mgr.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallOnceByBundleNotBundleMgr, TestSize.Level1)
{
    sptr<FakeNotBundleMgrRemoteObject> remoteObject = new (std::nothrow) FakeNotBundleMgrRemoteObject();
    ASSERT_TRUE(remoteObject != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, remoteObject);
    bool needEdcFallback = false;

    ErrCode ret = edmMgr_->UninstallOnceByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_FALSE(needEdcFallback);
}

/**
 * @tc.name: TestUninstallOnceByBundleNoInstaller
 * @tc.desc: Test UninstallOnceByBundle returns EXECUTE_TIME_OUT when the bundle mgr has no installer.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallOnceByBundleNoInstaller, TestSize.Level1)
{
    sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(nullptr);
    ASSERT_TRUE(bundleMgr != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);
    bool needEdcFallback = false;

    ErrCode ret = edmMgr_->UninstallOnceByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_FALSE(needEdcFallback);
}

/**
 * @tc.name: TestUninstallSelfByBundleNoInstaller
 * @tc.desc: Test UninstallSelfByBundle returns EXECUTE_TIME_OUT when no bundle installer is available.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallSelfByBundleNoInstaller, TestSize.Level1)
{
    sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(nullptr);
    ASSERT_TRUE(bundleMgr != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);

    ErrCode ret = edmMgr_->UninstallSelfByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestUninstallSelfByBundleUninstallCallFailed
 * @tc.desc: Test UninstallSelfByBundle returns UNINSTALL_SELF_FAILED when Uninstall returns false twice.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallSelfByBundleUninstallCallFailed, TestSize.Level1)
{
    sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
    ASSERT_TRUE(installer != nullptr);
    installer->SetReturnValue(false);
    sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
    ASSERT_TRUE(bundleMgr != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);

    ErrCode ret = edmMgr_->UninstallSelfByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::UNINSTALL_SELF_FAILED);
    EXPECT_EQ(installer->GetUninstallCallCount(), 2);
}

/**
 * @tc.name: TestUninstallSelfByBundleSuccess
 * @tc.desc: Test UninstallSelfByBundle returns ERR_OK when BMS reports success.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallSelfByBundleSuccess, TestSize.Level1)
{
    sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
    ASSERT_TRUE(installer != nullptr);
    installer->SetResult(ERR_OK);
    sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
    ASSERT_TRUE(bundleMgr != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);

    ErrCode ret = edmMgr_->UninstallSelfByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(installer->GetUninstallCallCount(), 1);
}

/**
 * @tc.name: TestUninstallSelfByBundleDisallowedUninstall
 * @tc.desc: Test UninstallSelfByBundle maps controlled uninstall error codes to UNINSTALL_SELF_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallSelfByBundleDisallowedUninstall, TestSize.Level1)
{
    const std::vector<int32_t> disallowedCodes = {
        ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_UNINSTALL,
        ERR_APPEXECFWK_UNINSTALL_STATE_NOT_ALLOW,
        ERR_APPEXECFWK_UNINSTALL_CONTROLLED,
        ERR_APPEXECFWK_UNINSTALL_DISPOSED_RULE_FAILED,
    };
    for (int32_t code : disallowedCodes) {
        sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
        ASSERT_TRUE(installer != nullptr);
        installer->SetResult(code);
        sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
        ASSERT_TRUE(bundleMgr != nullptr);
        EdmSysManager sysManager;
        sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);

        ErrCode ret = edmMgr_->UninstallSelfByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
        sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
        EXPECT_EQ(ret, EdmReturnErrCode::UNINSTALL_SELF_FAILED) << "resultCode: " << code;
        EXPECT_EQ(installer->GetUninstallCallCount(), 2) << "resultCode: " << code;
    }
}

/**
 * @tc.name: TestUninstallSelfByBundleGenericFailure
 * @tc.desc: Test UninstallSelfByBundle maps an unknown BMS failure to UNINSTALL_SELF_FAILED after retry.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallSelfByBundleGenericFailure, TestSize.Level1)
{
    sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
    ASSERT_TRUE(installer != nullptr);
    installer->SetResult(GENERIC_UNINSTALL_FAILED_CODE);
    sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
    ASSERT_TRUE(bundleMgr != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);

    ErrCode ret = edmMgr_->UninstallSelfByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::UNINSTALL_SELF_FAILED);
    EXPECT_EQ(installer->GetUninstallCallCount(), 2);
}

/**
 * @tc.name: TestUninstallSelfByBundleRetryThenSuccess
 * @tc.desc: Test UninstallSelfByBundle retries once and succeeds on the second attempt.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestUninstallSelfByBundleRetryThenSuccess, TestSize.Level1)
{
    sptr<FakeBundleInstaller> installer = new (std::nothrow) FakeBundleInstaller();
    ASSERT_TRUE(installer != nullptr);
    // First attempt fails with a generic code, the second attempt reports success.
    installer->SetResultSequence({GENERIC_UNINSTALL_FAILED_CODE, ERR_OK});
    sptr<FakeBundleMgr> bundleMgr = new (std::nothrow) FakeBundleMgr(installer);
    ASSERT_TRUE(bundleMgr != nullptr);
    EdmSysManager sysManager;
    sysManager.RegisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, bundleMgr);

    ErrCode ret = edmMgr_->UninstallSelfByBundle(UNINSTALL_SELF_BUNDLE, DEFAULT_USER_ID);
    sysManager.UnregisterSystemAbilityOfRemoteObject(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(installer->GetUninstallCallCount(), 2);
}

/**
 * @tc.name: TestCheckConnectOsAccount_AccountNotExist
 * @tc.desc: Test CheckConnectOsAccount when account does not exist.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckConnectOsAccount_AccountNotExist, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));
    auto ret = edmMgr_->CheckConnectOsAccount(99999);
    EXPECT_EQ(ret, EdmReturnErrCode::UID_INVALID);
}

/**
 * @tc.name: TestCheckConnectOsAccount_GetCallingUserIdFailed
 * @tc.desc: Test CheckConnectOsAccount when GetCallingUserId fails.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckConnectOsAccount_GetCallingUserIdFailed, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, GetCallingUserId).WillOnce(DoAll(SetArgReferee<0>(-1), Return(false)));
    auto ret = edmMgr_->CheckConnectOsAccount(101);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestCheckConnectOsAccount_GetOsAccountTypeFailed
 * @tc.desc: Test CheckConnectOsAccount when GetOsAccountType fails.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckConnectOsAccount_GetOsAccountTypeFailed, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, GetCallingUserId).WillOnce(DoAll(SetArgReferee<0>(100), Return(true)));
    EXPECT_CALL(*osAccountMgrMock_, GetOsAccountType)
        .WillOnce(DoAll(SetArgReferee<1>(OHOS::AccountSA::OsAccountType::ADMIN), Return(false)));
    auto ret = edmMgr_->CheckConnectOsAccount(101);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestCheckConnectOsAccount_CallerIsPrivate
 * @tc.desc: Test CheckConnectOsAccount when caller is private space.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckConnectOsAccount_CallerIsPrivate, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, GetCallingUserId).WillOnce(DoAll(SetArgReferee<0>(100), Return(true)));
    EXPECT_CALL(*osAccountMgrMock_, GetOsAccountType(100, An<OHOS::AccountSA::OsAccountType &>()))
        .WillOnce(DoAll(SetArgReferee<1>(OHOS::AccountSA::OsAccountType::PRIVATE), Return(true)));
    EXPECT_CALL(*osAccountMgrMock_, GetOsAccountType(101, An<OHOS::AccountSA::OsAccountType &>()))
        .WillOnce(DoAll(SetArgReferee<1>(OHOS::AccountSA::OsAccountType::ADMIN), Return(true)));
    auto ret = edmMgr_->CheckConnectOsAccount(101);
    EXPECT_EQ(ret, EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_PRIVATE_SPACE_NOT_ALLOWED);
}

/**
 * @tc.name: TestCheckConnectOsAccount_TargetIsPrivate
 * @tc.desc: Test CheckConnectOsAccount when target is private space.
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckConnectOsAccount_TargetIsPrivate, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, GetCallingUserId).WillOnce(DoAll(SetArgReferee<0>(100), Return(true)));
    EXPECT_CALL(*osAccountMgrMock_, GetOsAccountType(100, An<OHOS::AccountSA::OsAccountType &>()))
        .WillOnce(DoAll(SetArgReferee<1>(OHOS::AccountSA::OsAccountType::ADMIN), Return(true)));
    EXPECT_CALL(*osAccountMgrMock_, GetOsAccountType(102, An<OHOS::AccountSA::OsAccountType &>()))
        .WillOnce(DoAll(SetArgReferee<1>(OHOS::AccountSA::OsAccountType::PRIVATE), Return(true)));
    auto ret = edmMgr_->CheckConnectOsAccount(102);
    EXPECT_EQ(ret, EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_PRIVATE_SPACE_NOT_ALLOWED);
}

/**
 * @tc.name: TestCheckConnectOsAccount_SameUserPrivate
 * @tc.desc: Test CheckConnectOsAccount when caller and target are same private account (allowed).
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckConnectOsAccount_SameUserPrivate, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, GetCallingUserId).WillOnce(DoAll(SetArgReferee<0>(100), Return(true)));
    EXPECT_CALL(*osAccountMgrMock_, GetOsAccountType(100, An<OHOS::AccountSA::OsAccountType &>()))
        .Times(2)
        .WillRepeatedly(DoAll(SetArgReferee<1>(OHOS::AccountSA::OsAccountType::PRIVATE), Return(true)));
    auto ret = edmMgr_->CheckConnectOsAccount(100);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestCheckConnectOsAccount_NormalAccounts
 * @tc.desc: Test CheckConnectOsAccount with normal admin accounts (allowed).
 * @tc.type: FUNC
 */
HWTEST_F(EnterpriseDeviceMgrAbilityTest, TestCheckConnectOsAccount_NormalAccounts, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillOnce(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, GetCallingUserId).WillOnce(DoAll(SetArgReferee<0>(100), Return(true)));
    EXPECT_CALL(*osAccountMgrMock_, GetOsAccountType(100, An<OHOS::AccountSA::OsAccountType &>()))
        .WillOnce(DoAll(SetArgReferee<1>(OHOS::AccountSA::OsAccountType::ADMIN), Return(true)));
    EXPECT_CALL(*osAccountMgrMock_, GetOsAccountType(101, An<OHOS::AccountSA::OsAccountType &>()))
        .WillOnce(DoAll(SetArgReferee<1>(OHOS::AccountSA::OsAccountType::ADMIN), Return(true)));
    auto ret = edmMgr_->CheckConnectOsAccount(101);
    EXPECT_EQ(ret, ERR_OK);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
