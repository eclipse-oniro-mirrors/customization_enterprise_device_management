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

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <string>
#include <system_ability_definition.h>
#include <vector>

#include "device_settings_proxy.h"
#include "edm_ipc_interface_code.h"
#include "edm_sys_manager_mock.h"
#include "func_code.h"
#include "enterprise_device_mgr_stub_mock.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string ADMIN_PACKAGENAME = "com.edm.test.demo";
class DeviceSettingsProxyTest : public testing::Test {
protected:
    void SetUp() override;

    void TearDown() override;

    static void TearDownTestSuite(void);
    std::shared_ptr<DeviceSettingsProxy> deviceSettingsProxy = nullptr;
    std::shared_ptr<EdmSysManager> edmSysManager_ = nullptr;
    sptr<EnterpriseDeviceMgrStubMock> object_ = nullptr;
};

void DeviceSettingsProxyTest::SetUp()
{
    deviceSettingsProxy = DeviceSettingsProxy::GetDeviceSettingsProxy();
    edmSysManager_ = std::make_shared<EdmSysManager>();
    object_ = new (std::nothrow) EnterpriseDeviceMgrStubMock();
    edmSysManager_->RegisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID, object_);
    Utils::SetEdmServiceEnable();
}

void DeviceSettingsProxyTest::TearDown()
{
    // Clear gmock expectations before releasing mock to avoid leak detector failures.
    if (object_ != nullptr) {
        Mock::VerifyAndClearExpectations(object_.GetRefPtr());
    }
    deviceSettingsProxy.reset();
    edmSysManager_->UnregisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID);
    object_ = nullptr;
    Utils::SetEdmServiceDisable();
}

void DeviceSettingsProxyTest::TearDownTestSuite()
{
    ASSERT_FALSE(Utils::GetEdmServiceState());
    std::cout << "EdmServiceState : " << Utils::GetEdmServiceState() << std::endl;
}

/**
 * @tc.name: TestSetScreenOffTimeSuc
 * @tc.desc: Test SetGetScreenOffTime func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetScreenOffTimeSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t time = 30000;
    int32_t ret = deviceSettingsProxy->GetScreenOffTime(admin, time);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetScreenOffTimeFail
 * @tc.desc: Test SetGetScreenOffTime func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetScreenOffTimeFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t time = 30000;
    int32_t ret = deviceSettingsProxy->SetScreenOffTime(admin, time);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetScreenOffTimeSuc
 * @tc.desc: Test GetGetScreenOffTime func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetScreenOffTimeSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeIntSendRequestGetPolicy));
    int32_t info = -1;
    int32_t ret = deviceSettingsProxy->GetScreenOffTime(admin, info);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(info == 0);
}

/**
 * @tc.name: TestGetScreenOffTimeFail
 * @tc.desc: Test GetGetScreenOffTime func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetScreenOffTimeFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t info = 0;
    int32_t ret = deviceSettingsProxy->GetScreenOffTime(admin, info);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestInstallUserCertificateSuc
 * @tc.desc: Test InstallUserCertificate func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestInstallUserCertificateSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::vector<uint8_t> certArray;
    std::string alias = "alias";
    std::string stringRet;
    std::string innerCodeMsg;
    MessageParcel data;
    data.WriteParcelable(&admin);
    data.WriteUInt8Vector(certArray);
    data.WriteString(alias);
    int32_t ret = deviceSettingsProxy->InstallUserCertificate(data, stringRet, innerCodeMsg);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestInstallUserCertificateFail
 * @tc.desc: Test InstallUserCertificate func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestInstallUserCertificateFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<uint8_t> certArray;
    std::string alias = "alias";
    std::string stringRet;
    std::string innerCodeMsg;
    MessageParcel data;
    data.WriteParcelable(&admin);
    data.WriteUInt8Vector(certArray);
    data.WriteString(alias);
    int32_t ret = deviceSettingsProxy->InstallUserCertificate(data, stringRet, innerCodeMsg);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestUninstallUserCertificateSuc
 * @tc.desc: Test UninstallUserCertificate func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestUninstallUserCertificateSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::vector<uint8_t> certArray;
    std::string alias = "alias";
    std::string innerCodeMsg;
    MessageParcel data;
    data.WriteParcelable(&admin);
    data.WriteString(alias);
    int32_t ret = deviceSettingsProxy->UninstallUserCertificate(data, innerCodeMsg);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestUninstallUserCertificateFail
 * @tc.desc: Test UninstallUserCertificate func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestUninstallUserCertificateFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<uint8_t> certArray;
    std::string alias = "alias";
    std::string innerCodeMsg;
    MessageParcel data;
    data.WriteParcelable(&admin);
    data.WriteString(alias);
    int32_t ret = deviceSettingsProxy->UninstallUserCertificate(data, innerCodeMsg);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetPowerPolicySuc
 * @tc.desc: Test SetPowerPolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetPowerPolicySuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    PowerScene scene = PowerScene::TIME_OUT;
    PowerPolicy powerPolicy;
    int32_t ret = deviceSettingsProxy->SetPowerPolicy(admin, scene, powerPolicy);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetPowerPolicyFail
 * @tc.desc: Test SetPowerPolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetPowerPolicyFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    PowerScene scene = PowerScene::TIME_OUT;
    PowerPolicy powerPolicy;
    int32_t ret = deviceSettingsProxy->SetPowerPolicy(admin, scene, powerPolicy);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetPowerPolicySuc
 * @tc.desc: Test GetPowerPolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetPowerPolicySuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeIntSendRequestGetPolicy));
    PowerScene scene = PowerScene::TIME_OUT;
    PowerPolicy powerPolicy;
    int32_t ret = deviceSettingsProxy->GetPowerPolicy(admin, scene, powerPolicy);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetPowerPolicyFail
 * @tc.desc: Test GetPowerPolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetPowerPolicyFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    PowerScene scene = PowerScene::TIME_OUT;
    PowerPolicy powerPolicy;
    int32_t ret = deviceSettingsProxy->GetPowerPolicy(admin, scene, powerPolicy);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetWallPaperFail
 * @tc.desc: Test SetWallPaper func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetWallPaperFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t fd = 100;
    MessageParcel data;
    data.WriteParcelable(&admin);
    data.WriteFileDescriptor(fd);
    data.WriteBool(true);
    std::string errMsg;
    int32_t ret = deviceSettingsProxy->SetWallPaper(data, errMsg);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetWallPaperSuc
 * @tc.desc: Test SetWallPaper func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetWallPaperSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t fd = 100;
    MessageParcel data;
    data.WriteParcelable(&admin);
    data.WriteFileDescriptor(fd);
    data.WriteBool(true);
    std::string errMsg;
    int32_t ret = deviceSettingsProxy->SetWallPaper(data, errMsg);
    ASSERT_TRUE(ret == ERR_OK);
}


/**
 * @tc.name: TestSetEyeComforModetSuc
 * @tc.desc: Test SetEyeComfortMode func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetEyeComforModetSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::string mode = "off";
    int32_t ret = deviceSettingsProxy->SetEyeComfortMode(admin, mode);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetEyeComfortModeFail
 * @tc.desc: Test SetEyeComfortMode func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetEyeComfortModeFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::string mode = "off";
    int32_t ret = deviceSettingsProxy->SetEyeComfortMode(admin, mode);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetEyeComfortModeSuc
 * @tc.desc: Test GetEyeComfortMode func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetEyeComfortModeSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeIntSendRequestGetPolicy));
    std::string mode;
    int32_t ret = deviceSettingsProxy->GetEyeComfortMode(admin, mode);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetEyeComfortModeFail
 * @tc.desc: Test GetEyeComfortMode func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetEyeComfortModeFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::string mode;
    int32_t ret = deviceSettingsProxy->GetEyeComfortMode(admin, mode);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetDefaultInputMethodSuc
 * @tc.desc: Test SetDefaultInputMethod func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetDefaultInputMethodSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::string bundleName = "com.example.inputmethod";
    int32_t ret = deviceSettingsProxy->SetDefaultInputMethod(admin, bundleName);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestSetDefaultInputMethodFail
 * @tc.desc: Test SetDefaultInputMethod func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetDefaultInputMethodFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::string bundleName = "com.example.inputmethod";
    int32_t ret = deviceSettingsProxy->SetDefaultInputMethod(admin, bundleName);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetDeviceNameForAccountSuc
 * @tc.desc: Test SetDeviceNameForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetDeviceNameForAccountSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t id = 100;
    std::string name = "deviceName_test";
    int32_t ret = deviceSettingsProxy->SetValueForAccount(admin, id, name);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestSetDeviveNameForAccountFail
 * @tc.desc: Test SetDeviceNameForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetDeviveNameForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t id = 100;
    std::string name = "deviceName_test";
    int32_t ret = deviceSettingsProxy->SetValueForAccount(admin, id, name);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDeviceNameForAccountSuc
 * @tc.desc: Test GetDeviceNameForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetDeviceNameForAccountSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeIntSendRequestGetPolicy));
    int32_t id = 100;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetValueForAccount(admin, id, value);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetDeviceNameForAccountFail
 * @tc.desc: Test GetDeviceNameForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetDeviceNameForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t id = -1;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetValueForAccount(admin, id, value);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetFloatingNavigationForAccountSuc
 * @tc.desc: Test SetFloatingNavigationForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetFloatingNavigationForAccountSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t id = 100;
    std::string mode = "0";
    int32_t ret = deviceSettingsProxy->SetFloatingNavigationForAccount(admin, id, mode);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetFloatingNavigationForAccountFail
 * @tc.desc: Test SetFloatingNavigationForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetFloatingNavigationForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t id = 100;
    std::string mode = "0";
    int32_t ret = deviceSettingsProxy->SetFloatingNavigationForAccount(admin, id, mode);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetFloatingNavigationForAccountSuc
 * @tc.desc: Test GetFloatingNavigationForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetFloatingNavigationForAccountSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeIntSendRequestGetPolicy));
    int32_t id = 100;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetFloatingNavigationForAccount(admin, id, value);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetFloatingNavigationForAccountFail
 * @tc.desc: Test GetFloatingNavigationForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetFloatingNavigationForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t id = -1;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetFloatingNavigationForAccount(admin, id, value);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

static std::uint32_t GetExpectedFuncCodeNew(FuncOperateType operateType, EdmInterfaceCode code)
{
    return POLICY_FUNC_CODE_NEW(static_cast<std::uint32_t>(operateType), static_cast<std::uint32_t>(code));
}

/**
 * @tc.name: SetPowerModeValueForAccount_ScreenOffAc_Success
 * @tc.desc: Test SetPowerModeValueForAccount function with SCREEN_OFF_AC item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetPowerModeValueForAccount_ScreenOffAc_Success, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t accountId = 100;
    int32_t ret = deviceSettingsProxy->SetPowerModeValueForAccount(admin, accountId, SettingsItem::SCREEN_OFF_AC,
        "60000");
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(object_->code_, GetExpectedFuncCodeNew(FuncOperateType::SET, EdmInterfaceCode::POWER_MODE_SETTINGS));
}

/**
 * @tc.name: SetPowerModeValueForAccount_PowerPolicyDc_Success
 * @tc.desc: Test SetPowerModeValueForAccount function with POWER_POLICY_DC item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetPowerModeValueForAccount_PowerPolicyDc_Success, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t accountId = 100;
    std::string value = "{\"powerScene\":0,\"powerPolicy\":{\"powerPolicyAction\":1,\"delayTime\":1000}}";
    int32_t ret = deviceSettingsProxy->SetPowerModeValueForAccount(admin, accountId, SettingsItem::POWER_POLICY_DC,
        value);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(object_->code_, GetExpectedFuncCodeNew(FuncOperateType::SET, EdmInterfaceCode::POWER_MODE_SETTINGS));
}

/**
 * @tc.name: SetPowerModeValueForAccount_EdmServiceDisabled_AdminInactive
 * @tc.desc: Test SetPowerModeValueForAccount function without enable edm service.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetPowerModeValueForAccount_EdmServiceDisabled_AdminInactive, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t accountId = 100;
    int32_t ret = deviceSettingsProxy->SetPowerModeValueForAccount(admin, accountId, SettingsItem::SCREEN_OFF_DC,
        "60000");
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::ADMIN_INACTIVE));
}

/**
 * @tc.name: GetPowerModeValueForAccount_ScreenOffDc_Success
 * @tc.desc: Test GetPowerModeValueForAccount function with SCREEN_OFF_DC item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, GetPowerModeValueForAccount_ScreenOffDc_Success, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    int32_t accountId = 100;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetPowerModeValueForAccount(admin, accountId, SettingsItem::SCREEN_OFF_DC,
        value);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(value, RETURN_STRING);
    EXPECT_EQ(object_->code_, GetExpectedFuncCodeNew(FuncOperateType::GET, EdmInterfaceCode::POWER_MODE_SETTINGS));
}

/**
 * @tc.name: GetPowerModeValueForAccount_PowerPolicyAc_Success
 * @tc.desc: Test GetPowerModeValueForAccount function with POWER_POLICY_AC item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, GetPowerModeValueForAccount_PowerPolicyAc_Success, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    int32_t accountId = 100;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetPowerModeValueForAccount(admin, accountId, SettingsItem::POWER_POLICY_AC,
        value);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(value, RETURN_STRING);
    EXPECT_EQ(object_->code_, GetExpectedFuncCodeNew(FuncOperateType::GET, EdmInterfaceCode::POWER_MODE_SETTINGS));
}

/**
 * @tc.name: GetPowerModeValueForAccount_EdmServiceDisabled_AdminInactive
 * @tc.desc: Test GetPowerModeValueForAccount function without enable edm service.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, GetPowerModeValueForAccount_EdmServiceDisabled_AdminInactive, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t accountId = 100;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetPowerModeValueForAccount(admin, accountId, SettingsItem::SCREEN_OFF_AC,
        value);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::ADMIN_INACTIVE));
}

/**
 * @tc.name: GetValueForAccountWithoutAdmin_PowerMode_Success
 * @tc.desc: Test GetValueForAccountWithoutAdmin function.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, GetValueForAccountWithoutAdmin_PowerMode_Success, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    int32_t accountId = 100;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetValueForAccountWithoutAdmin(accountId, SettingsItem::SCREEN_OFF_AC, value,
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(value, RETURN_STRING);
}

/**
 * @tc.name: GetValueForAccountWithoutAdmin_PowerModeInvalidAccountId_UidInvalid
 * @tc.desc: Test GetValueForAccountWithoutAdmin function with invalid accountId.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, GetValueForAccountWithoutAdmin_PowerModeInvalidAccountId_UidInvalid,
    TestSize.Level1)
{
    int32_t accountId = 99;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetValueForAccountWithoutAdmin(accountId, SettingsItem::SCREEN_OFF_AC, value,
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::UID_INVALID));
}

/**
 * @tc.name: SetValueForAccountWithoutAdmin_ScreenOffAc_Success
 * @tc.desc: Test SetValueForAccountWithoutAdmin function with SCREEN_OFF_AC item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetValueForAccountWithoutAdmin_ScreenOffAc_Success, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t accountId = 100;
    int32_t ret = deviceSettingsProxy->SetValueForAccountWithoutAdmin(accountId, SettingsItem::SCREEN_OFF_AC, "60000",
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(object_->code_, GetExpectedFuncCodeNew(FuncOperateType::SET, EdmInterfaceCode::POWER_MODE_SETTINGS));
}

/**
 * @tc.name: SetValueForAccountWithoutAdmin_PowerPolicyDc_Success
 * @tc.desc: Test SetValueForAccountWithoutAdmin function with POWER_POLICY_DC item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetValueForAccountWithoutAdmin_PowerPolicyDc_Success, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t accountId = 100;
    std::string value = "{\"powerScene\":0,\"powerPolicy\":{\"powerPolicyAction\":1,\"delayTime\":1000}}";
    int32_t ret = deviceSettingsProxy->SetValueForAccountWithoutAdmin(accountId, SettingsItem::POWER_POLICY_DC, value,
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(object_->code_, GetExpectedFuncCodeNew(FuncOperateType::SET, EdmInterfaceCode::POWER_MODE_SETTINGS));
}

/**
 * @tc.name: SetValueForAccountWithoutAdmin_PowerModeInvalidAccountId_UidInvalid
 * @tc.desc: Test SetValueForAccountWithoutAdmin function with invalid accountId.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetValueForAccountWithoutAdmin_PowerModeInvalidAccountId_UidInvalid,
    TestSize.Level1)
{
    int32_t accountId = 99;
    int32_t ret = deviceSettingsProxy->SetValueForAccountWithoutAdmin(accountId, SettingsItem::SCREEN_OFF_AC, "60000",
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::UID_INVALID));
}

/**
 * @tc.name: SetValueForAccountWithoutAdmin_DeviceName_Success
 * @tc.desc: Test SetValueForAccountWithoutAdmin function with DEVICE_NAME item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetValueForAccountWithoutAdmin_DeviceName_Success, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t accountId = 100;
    int32_t ret = deviceSettingsProxy->SetValueForAccountWithoutAdmin(accountId, SettingsItem::DEVICE_NAME,
        "deviceName", EdmInterfaceCode::SET_DEVICE_NAME);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(object_->code_, GetExpectedFuncCodeNew(FuncOperateType::SET, EdmInterfaceCode::SET_DEVICE_NAME));
}

/**
 * @tc.name: SetValueForAccountWithoutAdmin_FloatingNavigation_Success
 * @tc.desc: Test SetValueForAccountWithoutAdmin function with FLOATING_NAVIGATION item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetValueForAccountWithoutAdmin_FloatingNavigation_Success, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t accountId = 100;
    int32_t ret = deviceSettingsProxy->SetValueForAccountWithoutAdmin(accountId, SettingsItem::FLOATING_NAVIGATION,
        "0", EdmInterfaceCode::SET_FLOATING_NAVIGATION);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(object_->code_,
        GetExpectedFuncCodeNew(FuncOperateType::SET, EdmInterfaceCode::SET_FLOATING_NAVIGATION));
}

/**
 * @tc.name: SetValueForAccountWithoutAdmin_DeviceNameInvalidAccountId_UidInvalid
 * @tc.desc: Test SetValueForAccountWithoutAdmin function with invalid accountId.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetValueForAccountWithoutAdmin_DeviceNameInvalidAccountId_UidInvalid,
    TestSize.Level1)
{
    int32_t accountId = 99;
    int32_t ret = deviceSettingsProxy->SetValueForAccountWithoutAdmin(accountId, SettingsItem::DEVICE_NAME,
        "deviceName", EdmInterfaceCode::SET_DEVICE_NAME);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::UID_INVALID));
}

/**
 * @tc.name: GetValueForAccountWithoutAdmin_DeviceName_Success
 * @tc.desc: Test GetValueForAccountWithoutAdmin function with DEVICE_NAME item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, GetValueForAccountWithoutAdmin_DeviceName_Success, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    int32_t accountId = 100;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetValueForAccountWithoutAdmin(accountId, SettingsItem::DEVICE_NAME, value,
        EdmInterfaceCode::SET_DEVICE_NAME);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(value, RETURN_STRING);
}

/**
 * @tc.name: GetValueForAccountWithoutAdmin_FloatingNavigation_Success
 * @tc.desc: Test GetValueForAccountWithoutAdmin function with FLOATING_NAVIGATION item.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, GetValueForAccountWithoutAdmin_FloatingNavigation_Success, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    int32_t accountId = 100;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetValueForAccountWithoutAdmin(accountId,
        SettingsItem::FLOATING_NAVIGATION, value, EdmInterfaceCode::SET_FLOATING_NAVIGATION);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(value, RETURN_STRING);
}

/**
 * @tc.name: GetValueForAccountWithoutAdmin_DeviceNameInvalidAccountId_UidInvalid
 * @tc.desc: Test GetValueForAccountWithoutAdmin function with invalid accountId.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, GetValueForAccountWithoutAdmin_DeviceNameInvalidAccountId_UidInvalid,
    TestSize.Level1)
{
    int32_t accountId = 99;
    std::string value;
    int32_t ret = deviceSettingsProxy->GetValueForAccountWithoutAdmin(accountId, SettingsItem::DEVICE_NAME, value,
        EdmInterfaceCode::SET_DEVICE_NAME);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::UID_INVALID));
}

/**
 * @tc.name: TestSetSwitchStatusSuccess
 * @tc.desc: Test SetSwitchStatus func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetSwitchStatusSuccess, TestSize.Level1)
{
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteBool(false);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = deviceSettingsProxy->SetSwitchStatus(data);
    ASSERT_TRUE(ret == ERR_OK);
}
 
/**
* @tc.name: TestSetSwitchStatusFail
* @tc.desc: Test SetSwitchStatus func without enable edm service.
* @tc.type: FUNC
*/
HWTEST_F(DeviceSettingsProxyTest, TestSetSwitchStatusFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteBool(false);
    int32_t ret = deviceSettingsProxy->SetSwitchStatus(data);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetHiddenSettingsMenuSuc
 * @tc.desc: Test GetHiddenSettingsMenu func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetHiddenSettingsMenuSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeIntSendRequestGetPolicy));
    int32_t id = 100;
    std::vector<int32_t> hiddenSettingsMenu;
    int32_t ret = deviceSettingsProxy->GetHiddenSettingsMenu(admin, id, hiddenSettingsMenu);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetHiddenSettingsMenuFail
 * @tc.desc: Test GetHiddenSettingsMenu func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetHiddenSettingsMenuFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t id = -1;
    std::vector<int32_t> hiddenSettingsMenu;
    int32_t ret = deviceSettingsProxy->GetHiddenSettingsMenu(admin, id, hiddenSettingsMenu);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddHiddenSettingsMenuSuc
 * @tc.desc: Test AddHiddenSettingsMenu func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestAddHiddenSettingsMenuSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t id = 100;
    std::vector<int32_t> hiddenSettingsMenu = {0, 1, 2};
    int32_t ret = deviceSettingsProxy->AddHiddenSettingsMenu(admin, id, hiddenSettingsMenu);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestAddHiddenSettingsMenuFail
 * @tc.desc: Test AddHiddenSettingsMenu func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestAddHiddenSettingsMenuFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t id = -1;
    std::vector<int32_t> hiddenSettingsMenu = {0, 1, 2};
    int32_t ret = deviceSettingsProxy->AddHiddenSettingsMenu(admin, id, hiddenSettingsMenu);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveHiddenSettingsMenuSuc
 * @tc.desc: Test RemoveHiddenSettingsMenu func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestRemoveHiddenSettingsMenuSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t id = 100;
    std::vector<int32_t> hiddenSettingsMenu = {0, 1, 2};
    int32_t ret = deviceSettingsProxy->RemoveHiddenSettingsMenu(admin, id, hiddenSettingsMenu);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestRemoveHiddenSettingsMenuFail
 * @tc.desc: Test RemoveHiddenSettingsMenu func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestRemoveHiddenSettingsMenuFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t id = -1;
    std::vector<int32_t> hiddenSettingsMenu = {0, 1, 2};
    int32_t ret = deviceSettingsProxy->RemoveHiddenSettingsMenu(admin, id, hiddenSettingsMenu);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddHiddenSettingsMenu_AddedPcMenuIds_SerializedCorrectly
 * @tc.desc: Verify add hidden settings menu serializes all newly added PC menu ids
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestAddHiddenSettingsMenu_AddedPcMenuIds_SerializedCorrectly, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t userId = 100;
    std::vector<int32_t> addedIds;
    for (int32_t id = 43; id <= MAX_SETTINGS_MENU_ID; id++) {
        addedIds.push_back(id);
    }
    uint32_t expectedCode = POLICY_FUNC_CODE(
        static_cast<uint32_t>(FuncOperateType::SET), EdmInterfaceCode::HIDDEN_SETTINGS_MENU);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([&expectedCode, &userId, &addedIds](
            uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &) {
            EXPECT_EQ(expectedCode, code);
            EXPECT_FALSE(data.ReadInterfaceToken().empty());
            int32_t hasUserId = 0;
            int32_t parsedUserId = 0;
            std::string permissionTag;
            std::vector<int32_t> parsedIds;
            EXPECT_TRUE(data.ReadInt32(hasUserId));
            EXPECT_TRUE(data.ReadInt32(parsedUserId));
            std::unique_ptr<AppExecFwk::ElementName> parsedAdmin(data.ReadParcelable<AppExecFwk::ElementName>());
            EXPECT_TRUE(data.ReadString(permissionTag));
            EXPECT_TRUE(data.ReadInt32Vector(&parsedIds));
            EXPECT_EQ(HAS_USERID, hasUserId);
            EXPECT_EQ(userId, parsedUserId);
            EXPECT_EQ(WITHOUT_PERMISSION_TAG, permissionTag);
            EXPECT_EQ(addedIds, parsedIds);
            EXPECT_NE(nullptr, parsedAdmin.get());
            if (parsedAdmin != nullptr) {
                EXPECT_EQ(ADMIN_PACKAGENAME, parsedAdmin->GetBundleName());
            }
            reply.WriteInt32(ERR_OK);
            return 0;
        }));
    EXPECT_EQ(ERR_OK, deviceSettingsProxy->AddHiddenSettingsMenu(admin, userId, addedIds));
}

/**
 * @tc.name: TestGetHiddenSettingsMenu_AddedPcMenuIds_DeserializedCorrectly
 * @tc.desc: Verify get hidden settings menu parses all newly added PC menu ids
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetHiddenSettingsMenu_AddedPcMenuIds_DeserializedCorrectly, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t userId = 100;
    std::vector<int32_t> addedIds;
    for (int32_t id = 43; id <= MAX_SETTINGS_MENU_ID; id++) {
        addedIds.push_back(id);
    }
    uint32_t expectedCode = POLICY_FUNC_CODE(
        static_cast<uint32_t>(FuncOperateType::GET), EdmInterfaceCode::HIDDEN_SETTINGS_MENU);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([&expectedCode, &userId, &addedIds](
            uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &) {
            EXPECT_EQ(expectedCode, code);
            EXPECT_FALSE(data.ReadInterfaceToken().empty());
            int32_t hasUserId = 0;
            int32_t parsedUserId = 0;
            std::string permissionTag;
            int32_t hasAdmin = 0;
            EXPECT_TRUE(data.ReadInt32(hasUserId));
            EXPECT_TRUE(data.ReadInt32(parsedUserId));
            EXPECT_TRUE(data.ReadString(permissionTag));
            EXPECT_TRUE(data.ReadInt32(hasAdmin));
            std::unique_ptr<AppExecFwk::ElementName> parsedAdmin(data.ReadParcelable<AppExecFwk::ElementName>());
            EXPECT_EQ(HAS_USERID, hasUserId);
            EXPECT_EQ(userId, parsedUserId);
            EXPECT_EQ(WITHOUT_PERMISSION_TAG, permissionTag);
            EXPECT_EQ(HAS_ADMIN, hasAdmin);
            EXPECT_NE(nullptr, parsedAdmin.get());
            if (parsedAdmin != nullptr) {
                EXPECT_EQ(ADMIN_PACKAGENAME, parsedAdmin->GetBundleName());
            }
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32Vector(addedIds);
            return 0;
        }));
    std::vector<int32_t> queried;
    EXPECT_EQ(ERR_OK, deviceSettingsProxy->GetHiddenSettingsMenu(admin, userId, queried));
    EXPECT_EQ(addedIds, queried);
}

/**
 * @tc.name: TestGetSwitchStatusFail
 * @tc.desc: Test GetSwitchStatus func without edm service enabled.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetSwitchStatusFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    SwitchStatus status = SwitchStatus::UNKNOWN;
    int32_t ret = deviceSettingsProxy->GetSwitchStatus(data, status);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
    EXPECT_EQ(status, SwitchStatus::UNKNOWN);
}

/**
 * @tc.name: TestGetSwitchStatusSendRequestFail
 * @tc.desc: Test GetSwitchStatus func when SendRequest fails.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetSwitchStatusSendRequestFail, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    SwitchStatus status = SwitchStatus::UNKNOWN;
    int32_t ret = deviceSettingsProxy->GetSwitchStatus(data, status);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_EQ(status, SwitchStatus::UNKNOWN);
}

/**
 * @tc.name: TestGetSwitchStatusPolicyErr
 * @tc.desc: Test GetSwitchStatus func when reply returns error code.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetSwitchStatusPolicyErr, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(EdmReturnErrCode::ADMIN_INACTIVE);
            return 0;
        }));
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    SwitchStatus status = SwitchStatus::UNKNOWN;
    int32_t ret = deviceSettingsProxy->GetSwitchStatus(data, status);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
    EXPECT_EQ(status, SwitchStatus::UNKNOWN);
}

/**
 * @tc.name: TestGetSwitchStatusSuc
 * @tc.desc: Test GetSwitchStatus func when switch status is ON.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetSwitchStatusSuc, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeIntSendRequestGetPolicy));
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    SwitchStatus status = SwitchStatus::UNKNOWN;
    int32_t ret = deviceSettingsProxy->GetSwitchStatus(data, status);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(status, SwitchStatus::ON);
}

/**
 * @tc.name: TestGetSwitchStatusOff
 * @tc.desc: Test GetSwitchStatus func when switch status is OFF.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetSwitchStatusOff, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32(static_cast<int32_t>(SwitchStatus::OFF));
            return 0;
        }));
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    SwitchStatus status = SwitchStatus::UNKNOWN;
    int32_t ret = deviceSettingsProxy->GetSwitchStatus(data, status);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(status, SwitchStatus::OFF);
}

/**
 * @tc.name: TestGetSwitchStatusForceOn
 * @tc.desc: Test GetSwitchStatus func when switch status is FORCE_ON (upper boundary).
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetSwitchStatusForceOn, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32(static_cast<int32_t>(SwitchStatus::FORCE_ON));
            return 0;
        }));
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    SwitchStatus status = SwitchStatus::UNKNOWN;
    int32_t ret = deviceSettingsProxy->GetSwitchStatus(data, status);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(status, SwitchStatus::FORCE_ON);
}

/**
 * @tc.name: TestGetSwitchStatusUnknown
 * @tc.desc: Test GetSwitchStatus func when switch status is UNKNOWN (lower boundary).
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetSwitchStatusUnknown, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32(static_cast<int32_t>(SwitchStatus::UNKNOWN));
            return 0;
        }));
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    SwitchStatus status = SwitchStatus::ON;
    int32_t ret = deviceSettingsProxy->GetSwitchStatus(data, status);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(status, SwitchStatus::UNKNOWN);
}

/**
 * @tc.name: TestGetSwitchStatusInvalidLower
 * @tc.desc: Test GetSwitchStatus func when switch status is below UNKNOWN (invalid).
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetSwitchStatusInvalidLower, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32(static_cast<int32_t>(SwitchStatus::UNKNOWN) - 1);
            return 0;
        }));
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    SwitchStatus status = SwitchStatus::UNKNOWN;
    int32_t ret = deviceSettingsProxy->GetSwitchStatus(data, status);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_EQ(status, SwitchStatus::UNKNOWN);
}

/**
 * @tc.name: TestGetSwitchStatusInvalidUpper
 * @tc.desc: Test GetSwitchStatus func when switch status is above FORCE_ON (invalid).
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetSwitchStatusInvalidUpper, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32(static_cast<int32_t>(SwitchStatus::FORCE_ON) + 1);
            return 0;
        }));
    MessageParcel data;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    SwitchStatus status = SwitchStatus::UNKNOWN;
    int32_t ret = deviceSettingsProxy->GetSwitchStatus(data, status);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_EQ(status, SwitchStatus::UNKNOWN);
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoSuc
 * @tc.desc: Test SetEnterpriseDisplayInfo func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetEnterpriseDisplayInfoSuc, TestSize.Level1)
{
    EXPECT_CALL(*object_, SetEnterpriseDisplayInfo(_)).Times(1).WillOnce(Return(ERR_OK));
    int32_t ret = deviceSettingsProxy->SetEnterpriseDisplayInfo(R"({"default":"en","en":"ExampleCorp"})");
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetEnterpriseDisplayInfoSuc
 * @tc.desc: Test GetEnterpriseDisplayInfo func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetEnterpriseDisplayInfoSuc, TestSize.Level1)
{
    EXPECT_CALL(*object_, GetEnterpriseDisplayInfo(_)).Times(1)
        .WillOnce(DoAll(SetArgReferee<0>("displayInfo"), Return(ERR_OK)));
    std::string result;
    int32_t ret = deviceSettingsProxy->GetEnterpriseDisplayInfo(result);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(result, "displayInfo");
}

/**
 * @tc.name: TestSetEnterpriseDisplayInfoFail
 * @tc.desc: Test SetEnterpriseDisplayInfo propagates the error code returned by the inner proxy.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetEnterpriseDisplayInfoFail, TestSize.Level1)
{
    EXPECT_CALL(*object_, SetEnterpriseDisplayInfo(_)).Times(1)
        .WillOnce(Return(EdmReturnErrCode::SYSTEM_ABNORMALLY));
    int32_t ret = deviceSettingsProxy->SetEnterpriseDisplayInfo(R"({"default":"en","en":"ExampleCorp"})");
    EXPECT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestGetEnterpriseDisplayInfoFail
 * @tc.desc: Test GetEnterpriseDisplayInfo propagates the error code returned by the inner proxy.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetEnterpriseDisplayInfoFail, TestSize.Level1)
{
    EXPECT_CALL(*object_, GetEnterpriseDisplayInfo(_)).Times(1)
        .WillOnce(Return(EdmReturnErrCode::SYSTEM_ABNORMALLY));
    std::string result;
    int32_t ret = deviceSettingsProxy->GetEnterpriseDisplayInfo(result);
    EXPECT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

#ifdef FEATURE_PC_ONLY
/**
 * @tc.name: SetScreenExtendPolicy_AllScreens_Success
 * @tc.desc: SetScreenExtendPolicy with screenId 0 succeeds via HandleDevicePolicyNew
 *     when edm service is available.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetScreenExtendPolicy_AllScreens_Success, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = deviceSettingsProxy->SetScreenExtendPolicy(0, ExtendPolicy::MIRROR);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetScreenExtendPolicy_SpecificScreen_Success
 * @tc.desc: SetScreenExtendPolicy with a specific screen id succeeds via HandleDevicePolicyNew.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetScreenExtendPolicy_SpecificScreen_Success, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = deviceSettingsProxy->SetScreenExtendPolicy(1, ExtendPolicy::EXTEND);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: SetScreenExtendPolicy_ServiceDisable_AdminInactive
 * @tc.desc: SetScreenExtendPolicy fails when edm service is disabled.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, SetScreenExtendPolicy_ServiceDisable_AdminInactive, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    int32_t ret = deviceSettingsProxy->SetScreenExtendPolicy(0, ExtendPolicy::MIRROR);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}
#endif

/**
 * @tc.name: TestSetDisallowedPolicyImplicitAdminSuc
 * @tc.desc: Test SetDisallowedPolicyImplicitAdmin success func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestSetDisallowedPolicyImplicitAdminSuc, TestSize.Level1)
{
    MessageParcel data;
    data.WriteBool(true);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = deviceSettingsProxy->SetDisallowedPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetDisallowedPolicyImplicitAdminSuc
 * @tc.desc: Test GetDisallowedPolicyImplicitAdmin success func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetDisallowedPolicyImplicitAdminSuc, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = deviceSettingsProxy->GetDisallowedPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED, result);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicyImplicitAdminReadBoolFail
 * @tc.desc: Test GetDisallowedPolicyImplicitAdmin when the reply contains no bool.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetDisallowedPolicyImplicitAdminReadBoolFail, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyWithoutBool));
    bool result = true;
    int32_t ret = deviceSettingsProxy->GetDisallowedPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED, result);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: TestGetArrayStringPolicyImplicitAdminSuc
 * @tc.desc: Test GetArrayStringPolicyImplicitAdmin success func.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceSettingsProxyTest, TestGetArrayStringPolicyImplicitAdminSuc, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    std::vector<std::string> result;
    int32_t ret = deviceSettingsProxy->GetArrayStringPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST, result);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_FALSE(result.empty());
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
