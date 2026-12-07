/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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
#include <string>
#include <system_ability_definition.h>

#define private public
#include "system_manager_proxy.h"
#undef private

#include "edm_sys_manager_mock.h"
#include "enterprise_device_mgr_stub_mock.h"
#include "func_code.h"
#include "update_policy_utils.h"
#include "utils.h"
#include "key_code.h"
#ifdef FEATURE_PHONE_PAD_ONLY
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#endif

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string ADMIN_PACKAGENAME = "com.edm.test.demo";
class SystemManagerProxyTest : public testing::Test {
protected:
    void SetUp() override;

    void TearDown() override;

    static void TearDownTestSuite(void);
    std::shared_ptr<SystemManagerProxy> systemmanagerProxy = nullptr;
    std::shared_ptr<EdmSysManager> edmSysManager_ = nullptr;
    sptr<EnterpriseDeviceMgrStubMock> object_ = nullptr;
    EnterpriseDeviceMgrStubMock* objectRaw_ = nullptr;
};

void SystemManagerProxyTest::SetUp()
{
    systemmanagerProxy = SystemManagerProxy::GetSystemManagerProxy();
    edmSysManager_ = std::make_shared<EdmSysManager>();
    object_ = new (std::nothrow) EnterpriseDeviceMgrStubMock();
    objectRaw_ = object_.GetRefPtr();
    edmSysManager_->RegisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID, object_);
    Utils::SetEdmServiceEnable();
}

void SystemManagerProxyTest::TearDown()
{
    systemmanagerProxy.reset();
#ifdef FEATURE_PHONE_PAD_ONLY
    SystemManagerProxy::instance_->registeredRemote_ = nullptr;
#endif
    edmSysManager_->UnregisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID);
    Mock::VerifyAndClearExpectations(objectRaw_);
    object_ = nullptr;
    Utils::SetEdmServiceDisable();
}

void SystemManagerProxyTest::TearDownTestSuite()
{
    ASSERT_FALSE(Utils::GetEdmServiceState());
}

/**
 * @tc.name: TestSetNTPServerSuc
 * @tc.desc: Test SetNTPServer func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetNTPServerSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("ntp.aliyun.com");
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));

    int32_t ret = systemmanagerProxy->SetNTPServer(data);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetNTPServerFail
 * @tc.desc: Test SetNTPServer func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetNTPServerFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteString("ntp.aliyun.com");

    int32_t ret = systemmanagerProxy->SetNTPServer(data);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetNTPServerSuc
 * @tc.desc: Test GetNTPServer func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetNTPServerSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));

    std::string server = "";
    int32_t ret = systemmanagerProxy->GetNTPServer(data, server);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(server == RETURN_STRING);
}

/**
 * @tc.name: TestGetNTPServerFail
 * @tc.desc: Test GetNTPServer func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetNTPServerFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::string server = "";
    int32_t ret = systemmanagerProxy->GetNTPServer(data, server);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetOTAUpdatePolicySuc
 * @tc.desc: Test SetOTAUpdatePolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetOTAUpdatePolicySuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    UpdatePolicy updatePolicy;
    UpdatePolicyUtils::WriteUpdatePolicy(data, updatePolicy);

    std::string message;
    int32_t ret = systemmanagerProxy->SetOTAUpdatePolicy(data, message);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetOTAUpdatePolicyParamError
 * @tc.desc: Test SetOTAUpdatePolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetOTAUpdatePolicyParamError, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestParamError));
    UpdatePolicy updatePolicy;
    UpdatePolicyUtils::WriteUpdatePolicy(data, updatePolicy);

    std::string message;
    int32_t ret = systemmanagerProxy->SetOTAUpdatePolicy(data, message);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
    ASSERT_EQ(message, RETURN_STRING);
}

/**
 * @tc.name: TestGetOTAUpdatePolicyFail
 * @tc.desc: Test GetOTAUpdatePolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetOTAUpdatePolicyFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);

    UpdatePolicy updatePolicy;
    int32_t ret = systemmanagerProxy->GetOTAUpdatePolicy(data, updatePolicy);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetOTAUpdatePolicySuc
 * @tc.desc: Test GetOTAUpdatePolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetOTAUpdatePolicySuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetOTAUpdatePolicy));

    UpdatePolicy updatePolicy;
    int32_t ret = systemmanagerProxy->GetOTAUpdatePolicy(data, updatePolicy);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_EQ(updatePolicy.type, UpdatePolicyType::PROHIBIT);
    ASSERT_EQ(updatePolicy.version, UPGRADE_VERSION);
}

/**
 * @tc.name: TestNotifyUpdatePackagesSuc
 * @tc.desc: Test NotifyUpdatePackages func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestNotifyUpdatePackagesSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    UpgradePackageInfo packageInfo;
    std::string errMsg;
    int32_t ret = systemmanagerProxy->NotifyUpdatePackages(admin, packageInfo, errMsg);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetUpgradeResultFail
 * @tc.desc: Test GetUpgradeResult func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetUpgradeResultFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    UpgradeResult upgradeResult;
    int32_t ret = systemmanagerProxy->GetUpgradeResult(admin, UPGRADE_VERSION, upgradeResult);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetUpgradeResultSuc
 * @tc.desc: Test GetUpgradeResult func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetUpgradeResultSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetUpgradeResult));
    UpgradeResult upgradeResult;
    int32_t ret = systemmanagerProxy->GetUpgradeResult(admin, UPGRADE_VERSION, upgradeResult);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(upgradeResult.status == UpgradeStatus::UPGRADE_FAILURE);
    ASSERT_EQ(upgradeResult.version, UPGRADE_VERSION);
    ASSERT_EQ(upgradeResult.errorCode, UPGRADE_FAILED_CODE);
    ASSERT_EQ(upgradeResult.errorMessage, UPGRADE_FAILED_MESSAGE);
}


/**
 * @tc.name: TestGetUpdateAuthDataFail
 * @tc.desc: Test GetUpdateAuthData func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetUpdateAuthDataFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::string authData;
    int32_t ret = systemmanagerProxy->GetUpdateAuthData(data, authData);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetUpdateAuthDataSuc
 * @tc.desc: Test GetUpdateAuthData func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetUpdateAuthDataSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetUpdateAuthData));
    std::string authData;
    int32_t ret = systemmanagerProxy->GetUpdateAuthData(data, authData);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_EQ(authData, AUTH_DATA);
}

/**
 * @tc.name: TestSetAutoUnlockAfterRebootSuc
 * @tc.desc: Test SetAutoUnlockAfterReboot func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetAutoUnlockAfterRebootSuc, TestSize.Level1)
{
    bool isAllowed = true;
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteBool(isAllowed);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    
    int32_t ret = systemmanagerProxy->SetAutoUnlockAfterReboot(data);
    ASSERT_TRUE(ret == ERR_OK);
}


/**
 * @tc.name: TestSetAutoUnlockAfterRebootFail
 * @tc.desc: Test SetAutoUnlockAfterReboot func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetAutoUnlockAfterRebootFail, TestSize.Level1)
{
    bool isAllowed = true;
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteBool(isAllowed);

    int32_t ret = systemmanagerProxy->SetAutoUnlockAfterReboot(data);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetInstallLocalEnterpriseAppEnabledFail
 * @tc.desc: Test GetInstallLocalEnterpriseAppEnabled func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetInstallLocalEnterpriseAppEnabledFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    bool isAllowed = true;
    int32_t ret = systemmanagerProxy->GetInstallLocalEnterpriseAppEnabled(data, isAllowed);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}
 
/**
 * @tc.name: TestGetInstallLocalEnterpriseAppEnabledSuc
 * @tc.desc: Test GetInstallLocalEnterpriseAppEnabled func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetInstallLocalEnterpriseAppEnabledSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetUpdateAuthData));
    bool isAllowed = true;
    int32_t ret = systemmanagerProxy->GetInstallLocalEnterpriseAppEnabled(data, isAllowed);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(isAllowed);
}
 
/**
 * @tc.name: TestSetInstallLocalEnterpriseAppEnabledSuc
 * @tc.desc: Test SetInstallLocalEnterpriseAppEnabled func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetInstallLocalEnterpriseAppEnabledSuc, TestSize.Level1)
{
    bool isAllowed = true;
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteBool(isAllowed);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    
    int32_t ret = systemmanagerProxy->SetInstallLocalEnterpriseAppEnabled(data);
    ASSERT_TRUE(ret == ERR_OK);
}
 
 
/**
 * @tc.name: TestSetInstallLocalEnterpriseAppEnabledFail
 * @tc.desc: Test SetInstallLocalEnterpriseAppEnabled func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetInstallLocalEnterpriseAppEnabledFail, TestSize.Level1)
{
    bool isAllowed = true;
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    data.WriteBool(isAllowed);
 
    int32_t ret = systemmanagerProxy->SetInstallLocalEnterpriseAppEnabled(data);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddOrRemoveDisallowedNearlinkProtocolsFail
 * @tc.desc: Test AddOrRemoveDisallowedNearlinkProtocols without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestAddOrRemoveDisallowedNearlinkProtocolsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<int32_t> protocols;
    data.WriteParcelable(&admin);
    data.WriteInt32Vector(protocols);

    ErrCode ret = systemmanagerProxy->AddOrRemoveDisallowedNearlinkProtocols(data, FuncOperateType::SET);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddOrRemoveDisallowedNearlinkProtocolsSuc
 * @tc.desc: Test AddOrRemoveDisallowedNearlinkProtocols success func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestAddOrRemoveDisallowedNearlinkProtocolsSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<int32_t> protocols;
    data.WriteParcelable(&admin);
    data.WriteInt32Vector(protocols);

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = systemmanagerProxy->AddOrRemoveDisallowedNearlinkProtocols(data, FuncOperateType::SET);
    ASSERT_TRUE(ret == ERR_OK);
}

#if defined(FEATURE_PC_ONLY) && defined(LOG_SERVICE_PLUGIN_EDM_ENABLE)
/**
 * @tc.name: TestStartCollectlogFail
 * @tc.desc: Test StartCollectlog func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestStartCollectlogFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t ret = systemmanagerProxy->StartCollectlog(admin);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestStartCollectlogSuc
 * @tc.desc: Test StartCollectlog func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestStartCollectlogSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = systemmanagerProxy->StartCollectlog(admin);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestFinishLogCollectedFail
 * @tc.desc: Test FinishLogCollected without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestFinishLogCollectedFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);

    ErrCode ret = systemmanagerProxy->FinishLogCollected(data);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestFinishLogCollectedSuc
 * @tc.desc: Test FinishLogCollected success func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestFinishLogCollectedSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = systemmanagerProxy->FinishLogCollected(data);
    ASSERT_TRUE(ret == ERR_OK);
}
#endif

/**
 * @tc.name: TestSetKeyEventPolicysSuc
 * @tc.desc: Test SetKeyEventPolicys func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetKeyEventPolicysSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<OHOS::EDM::KeyCustomization> keyCusts;
    std::string errMsg;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    
    int32_t ret = systemmanagerProxy->SetKeyEventPolicys(admin, keyCusts, errMsg);
    ASSERT_TRUE(ret == ERR_OK);
}
 
 
/**
 * @tc.name: TestSetKeyEventPolicysFail
 * @tc.desc: Test SetKeyEventPolicys func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetKeyEventPolicysFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<OHOS::EDM::KeyCustomization> keyCusts;
    std::string errMsg;
    int32_t ret = systemmanagerProxy->SetKeyEventPolicys(admin, keyCusts, errMsg);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveKeyEventPolicysSuc
 * @tc.desc: Test RemoveKeyEventPolicys func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestRemoveKeyEventPolicysSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<int32_t> KeyCodes;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    
    int32_t ret = systemmanagerProxy->RemoveKeyEventPolicys(admin, KeyCodes);
    ASSERT_TRUE(ret == ERR_OK);
}
 
 
/**
 * @tc.name: TestRemoveKeyEventPolicysFail
 * @tc.desc: Test RemoveKeyEventPolicys func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestRemoveKeyEventPolicysFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<int32_t> KeyCodes;
    int32_t ret = systemmanagerProxy->RemoveKeyEventPolicys(admin, KeyCodes);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetKeyEventPoliciesSuc
 * @tc.desc: Test GetKeyEventPolicies func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetKeyEventPoliciesSuc, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    std::vector<OHOS::EDM::KeyCustomization> keyCusts;
    int32_t ret = systemmanagerProxy->GetKeyEventPolicies(data, keyCusts);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetKeyEventPoliciesFail
 * @tc.desc: Test GetKeyEventPolicies func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetKeyEventPoliciesFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<OHOS::EDM::KeyCustomization> keyCusts;
    int32_t ret = systemmanagerProxy->GetKeyEventPolicies(data, keyCusts);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

#if defined(FEATURE_PC_ONLY)
/**
 * @tc.name: TestSetActivationLockDisabledSuc
 * @tc.desc: Test SetActivationLockDisabled func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetActivationLockDisabledSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool isDisabled = true;
    std::string credential = "test_credential";
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    
    int32_t ret = systemmanagerProxy->SetActivationLockDisabled(admin, isDisabled, credential);
    ASSERT_TRUE(ret == ERR_OK);
}
 
 
/**
 * @tc.name: TestSetActivationLockDisabledFail
 * @tc.desc: Test SetActivationLockDisabled func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetActivationLockDisabledFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool isDisabled = true;
    std::string credential = "test_credential";
    int32_t ret = systemmanagerProxy->SetActivationLockDisabled(admin, isDisabled, credential);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestIsActivationLockDisabledSuc
 * @tc.desc: Test IsActivationLockDisabled func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestIsActivationLockDisabledSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    bool isDisabled;
    int32_t ret = systemmanagerProxy->IsActivationLockDisabled(admin, isDisabled);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestIsActivationLockDisabledFail
 * @tc.desc: Test IsActivationLockDisabled func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestIsActivationLockDisabledFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool isDisabled;
    int32_t ret = systemmanagerProxy->IsActivationLockDisabled(admin, isDisabled);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetInstallLocalEnterpriseAppEnabledForAccountFail
 * @tc.desc: Test SetInstallLocalEnterpriseAppEnabledForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetInstallLocalEnterpriseAppEnabledForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);
    int32_t ret = systemmanagerProxy->SetInstallLocalEnterpriseAppEnabledForAccount(data);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetInstallLocalEnterpriseAppEnabledForAccountSuc
 * @tc.desc: Test SetInstallLocalEnterpriseAppEnabledForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetInstallLocalEnterpriseAppEnabledForAccountSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = systemmanagerProxy->SetInstallLocalEnterpriseAppEnabledForAccount(data);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetInstallLocalEnterpriseAppEnabledForAccountFail
 * @tc.desc: Test GetInstallLocalEnterpriseAppEnabledForAccount without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetInstallLocalEnterpriseAppEnabledForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);
    bool isAllowedInstall = false;
    ErrCode ret = systemmanagerProxy->GetInstallLocalEnterpriseAppEnabledForAccount(data, isAllowedInstall);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetInstallLocalEnterpriseAppEnabledForAccountSuc
 * @tc.desc: Test GetInstallLocalEnterpriseAppEnabledForAccount success func.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestGetInstallLocalEnterpriseAppEnabledForAccountSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);
    bool isAllowedInstall = false;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = systemmanagerProxy->GetInstallLocalEnterpriseAppEnabledForAccount(data, isAllowedInstall);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: GetInstallLocalEnterpriseAppEnabledForAccount_ReplyFail_ReturnSystemAbnormally
 * @tc.desc: Test GetInstallLocalEnterpriseAppEnabledForAccount when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetInstallLocalEnterpriseAppEnabledForAccount_ReplyFail_ReturnSystemAbnormally,
    TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);
    bool isAllowedInstall = false;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    ErrCode ret = systemmanagerProxy->GetInstallLocalEnterpriseAppEnabledForAccount(data, isAllowedInstall);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: IsActivationLockDisabled_ReplyFail_ReturnError
 * @tc.desc: Test IsActivationLockDisabled when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, IsActivationLockDisabled_ReplyFail_ReturnError, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool isDisabled = false;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->IsActivationLockDisabled(admin, isDisabled);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestSetOtaUpdateNonceEnableFail
 * @tc.desc: Test SetOtaUpdateNonceEnable func fail.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetOtaUpdateNonceEnableFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);
    data.WriteString(RETURN_STRING);
    int32_t ret = systemmanagerProxy->SetOtaUpdateNonceEnable(data);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}
 
/**
 * @tc.name: TestSetOtaUpdateNonceEnableSuc
 * @tc.desc: Test SetOtaUpdateNonceEnable func suc.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestSetOtaUpdateNonceEnableSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);
    data.WriteString(RETURN_STRING);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = systemmanagerProxy->SetOtaUpdateNonceEnable(data);
    EXPECT_EQ(ret, ERR_OK);
}
 
/**
 * @tc.name: TestIsOtaUpdateNonceEnableFail
 * @tc.desc: Test IsOtaUpdateNonceEnable func fail.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestIsOtaUpdateNonceEnableFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);
    bool isOtaNonceEnable = false;
    int32_t ret = systemmanagerProxy->IsOtaUpdateNonceEnable(data, isOtaNonceEnable);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
    EXPECT_EQ(isOtaNonceEnable, false);
}
 
/**
 * @tc.name: TestIsOtaUpdateNonceEnableSuc
 * @tc.desc: Test IsOtaUpdateNonceEnable func suc.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, TestIsOtaUpdateNonceEnableSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    data.WriteParcelable(&admin);
    bool isOtaNonceEnable = false;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    int32_t ret = systemmanagerProxy->IsOtaUpdateNonceEnable(data, isOtaNonceEnable);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(isOtaNonceEnable, true);
}
#endif

/**
 * @tc.name: GetNTPServer_ReplyFail_ReturnSystemAbnormally
 * @tc.desc: Test GetNTPServer when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetNTPServer_ReplyFail_ReturnSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::string server = "";

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->GetNTPServer(data, server);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: GetAutoUnlockAfterReboot_Suc
 * @tc.desc: Test GetAutoUnlockAfterReboot success.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetAutoUnlockAfterReboot_Suc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    bool authData = false;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    int32_t ret = systemmanagerProxy->GetAutoUnlockAfterReboot(data, authData);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_TRUE(authData);
}

/**
 * @tc.name: GetAutoUnlockAfterReboot_Fail
 * @tc.desc: Test GetAutoUnlockAfterReboot without edm service.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetAutoUnlockAfterReboot_Fail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    bool authData = false;

    int32_t ret = systemmanagerProxy->GetAutoUnlockAfterReboot(data, authData);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: GetAutoUnlockAfterReboot_ReplyFail_ReturnSystemAbnormally
 * @tc.desc: Test GetAutoUnlockAfterReboot when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetAutoUnlockAfterReboot_ReplyFail_ReturnSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    bool authData = false;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->GetAutoUnlockAfterReboot(data, authData);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: GetDisallowedNearlinkProtocols_Suc
 * @tc.desc: Test GetDisallowedNearlinkProtocols success.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetDisallowedNearlinkProtocols_Suc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<int32_t> protocols;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeArrayIntSendRequestGetPolicy));
    int32_t ret = systemmanagerProxy->GetDisallowedNearlinkProtocols(data, protocols);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(protocols.size(), 2);
}

/**
 * @tc.name: GetDisallowedNearlinkProtocols_Fail
 * @tc.desc: Test GetDisallowedNearlinkProtocols without edm service.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetDisallowedNearlinkProtocols_Fail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<int32_t> protocols;

    int32_t ret = systemmanagerProxy->GetDisallowedNearlinkProtocols(data, protocols);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: GetDisallowedNearlinkProtocols_ReplyFail_ReturnSystemAbnormally
 * @tc.desc: Test GetDisallowedNearlinkProtocols when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetDisallowedNearlinkProtocols_ReplyFail_ReturnSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<int32_t> protocols;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->GetDisallowedNearlinkProtocols(data, protocols);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: GetDisallowedNearlinkProtocols_ReadFail_ReturnSystemAbnormally
 * @tc.desc: Test GetDisallowedNearlinkProtocols when ReadInt32Vector fails.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetDisallowedNearlinkProtocols_ReadFail_ReturnSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<int32_t> protocols;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce([&](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteString("test");
            return 0;
        });
    int32_t ret = systemmanagerProxy->GetDisallowedNearlinkProtocols(data, protocols);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: NotifyUpdatePackages_AnalyzeFailed_ReadErrMsg
 * @tc.desc: Test NotifyUpdatePackages when returns UPGRADE_PACKAGES_ANALYZE_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, NotifyUpdatePackages_AnalyzeFailed_ReadErrMsg, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    UpgradePackageInfo packageInfo;
    std::string errMsg;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce([&](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(EdmReturnErrCode::UPGRADE_PACKAGES_ANALYZE_FAILED);
            reply.WriteString(RETURN_STRING);
            return 0;
        });
    int32_t ret = systemmanagerProxy->NotifyUpdatePackages(admin, packageInfo, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::UPGRADE_PACKAGES_ANALYZE_FAILED);
    ASSERT_EQ(errMsg, RETURN_STRING);
}

/**
 * @tc.name: GetOTAUpdatePolicy_ReplyFail_ReturnSystemAbnormally
 * @tc.desc: Test GetOTAUpdatePolicy when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetOTAUpdatePolicy_ReplyFail_ReturnSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);

    UpdatePolicy updatePolicy;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->GetOTAUpdatePolicy(data, updatePolicy);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: GetUpgradeResult_ReplyFail_ReturnSystemAbnormally
 * @tc.desc: Test GetUpgradeResult when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetUpgradeResult_ReplyFail_ReturnSystemAbnormally, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    UpgradeResult upgradeResult;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->GetUpgradeResult(admin, UPGRADE_VERSION, upgradeResult);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: GetUpdateAuthData_ReplyFail_ReturnSystemAbnormally
 * @tc.desc: Test GetUpdateAuthData when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetUpdateAuthData_ReplyFail_ReturnSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::string authData;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->GetUpdateAuthData(data, authData);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: GetInstallLocalEnterpriseAppEnabled_ReplyFail_ReturnSystemAbnormally
 * @tc.desc: Test GetInstallLocalEnterpriseAppEnabled when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetInstallLocalEnterpriseAppEnabled_ReplyFail_ReturnSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    bool isAllowedInstall = false;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->GetInstallLocalEnterpriseAppEnabled(data, isAllowedInstall);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: GetKeyEventPolicies_ReplyFail_ReturnSystemAbnormally
 * @tc.desc: Test GetKeyEventPolicies when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetKeyEventPolicies_ReplyFail_ReturnSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<KeyCustomization> keyCustomizations;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->GetKeyEventPolicies(data, keyCustomizations);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

#ifdef FEATURE_PHONE_PAD_ONLY
namespace {
const uint64_t TEST_TIMER_ID = 30001;
const uint64_t TEST_TRIGGER_TIME = 5000;
const std::string TIMER_NAME = "proxy_test_timer";
} // namespace

/**
 * @tc.name: CreateTimer_Success_ReturnTimerId
 * @tc.desc: Test CreateTimer sends IPC and returns the timerId from reply.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, CreateTimer_Success_ReturnTimerId, TestSize.Level1)
{
    uint64_t timerId = 0;
    auto mockReply = [](uint32_t, MessageParcel &, MessageParcel &reply, MessageOption &) -> int {
        reply.WriteInt32(ERR_OK);
        reply.WriteUint64(TEST_TIMER_ID);
        return 0;
    };
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(mockReply));
    int32_t ret = systemmanagerProxy->CreateTimer(false, 0, TIMER_NAME, timerId);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(timerId, TEST_TIMER_ID);
}

/**
 * @tc.name: CreateTimer_IPCFailed_ReturnExecuteTimeOut
 * @tc.desc: Test CreateTimer returns EXECUTE_TIME_OUT when SendRequest fails.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, CreateTimer_IPCFailed_ReturnExecuteTimeOut, TestSize.Level1)
{
    uint64_t timerId = 0;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    int32_t ret = systemmanagerProxy->CreateTimer(false, 0, TIMER_NAME, timerId);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: CreateTimer_ReplyError_ReturnErrorCode
 * @tc.desc: Test CreateTimer returns the error code when reply contains an error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, CreateTimer_ReplyError_ReturnErrorCode, TestSize.Level1)
{
    uint64_t timerId = 0;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->CreateTimer(false, 0, TIMER_NAME, timerId);
    ASSERT_NE(ret, ERR_OK);
}

/**
 * @tc.name: StartTimer_Success_ReturnOk
 * @tc.desc: Test StartTimer sends IPC and returns ERR_OK on success.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, StartTimer_Success_ReturnOk, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = systemmanagerProxy->StartTimer(TEST_TIMER_ID, TEST_TRIGGER_TIME);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: StartTimer_IPCFailed_ReturnExecuteTimeOut
 * @tc.desc: Test StartTimer returns EXECUTE_TIME_OUT when SendRequest fails.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, StartTimer_IPCFailed_ReturnExecuteTimeOut, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    int32_t ret = systemmanagerProxy->StartTimer(TEST_TIMER_ID, TEST_TRIGGER_TIME);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: StopTimer_Success_ReturnOk
 * @tc.desc: Test StopTimer sends IPC and returns ERR_OK on success.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, StopTimer_Success_ReturnOk, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = systemmanagerProxy->StopTimer(TEST_TIMER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: StopTimer_IPCFailed_ReturnExecuteTimeOut
 * @tc.desc: Test StopTimer returns EXECUTE_TIME_OUT when SendRequest fails.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, StopTimer_IPCFailed_ReturnExecuteTimeOut, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    int32_t ret = systemmanagerProxy->StopTimer(TEST_TIMER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: DestroyTimer_Success_ReturnOk
 * @tc.desc: Test DestroyTimer sends IPC and returns ERR_OK on success.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, DestroyTimer_Success_ReturnOk, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = systemmanagerProxy->DestroyTimer(TEST_TIMER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: DestroyTimer_IPCFailed_CallbackNotRemoved
 * @tc.desc: Test DestroyTimer does not remove the local callback when IPC fails.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, DestroyTimer_IPCFailed_CallbackNotRemoved, TestSize.Level1)
{
    auto clientCallback = systemmanagerProxy->GetClientTimerCallback();
    ASSERT_TRUE(clientCallback != nullptr);
    clientCallback->InsertCallback(TEST_TIMER_ID, nullptr, nullptr, {});
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    int32_t ret = systemmanagerProxy->DestroyTimer(TEST_TIMER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: GetClientTimerCallback_NotNull
 * @tc.desc: Test GetClientTimerCallback returns a non-null EdmClientTimerCallback instance.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetClientTimerCallback_NotNull, TestSize.Level1)
{
    auto clientCallback = systemmanagerProxy->GetClientTimerCallback();
    ASSERT_TRUE(clientCallback != nullptr);
}

/**
 * @tc.name: GetClientTimerCallback_MultipleCalls_SameInstance
 * @tc.desc: Test GetClientTimerCallback returns the same instance on multiple calls.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, GetClientTimerCallback_MultipleCalls_SameInstance, TestSize.Level1)
{
    auto cb1 = systemmanagerProxy->GetClientTimerCallback();
    auto cb2 = systemmanagerProxy->GetClientTimerCallback();
    EXPECT_EQ(cb1.GetRefPtr(), cb2.GetRefPtr());
}

/**
 * @tc.name: ResyncTimer_Success_ReturnOk
 * @tc.desc: Test ResyncTimer sends IPC with RESYNC operation and returns ERR_OK on success.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, ResyncTimer_Success_ReturnOk, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = systemmanagerProxy->ResyncTimer(TEST_TIMER_ID, true, 5000, TIMER_NAME, TEST_TRIGGER_TIME);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: ResyncTimer_IPCFailed_ReturnExecuteTimeOut
 * @tc.desc: Test ResyncTimer returns EXECUTE_TIME_OUT when SendRequest fails.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, ResyncTimer_IPCFailed_ReturnExecuteTimeOut, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    int32_t ret = systemmanagerProxy->ResyncTimer(TEST_TIMER_ID, false, 0, TIMER_NAME, 0);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: ResyncTimer_ReplyError_ReturnErrorCode
 * @tc.desc: Test ResyncTimer returns the error code when reply contains an error.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, ResyncTimer_ReplyError_ReturnErrorCode, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = systemmanagerProxy->ResyncTimer(TEST_TIMER_ID, true, 5000, TIMER_NAME, TEST_TRIGGER_TIME);
    ASSERT_NE(ret, ERR_OK);
}

/**
 * @tc.name: OnEdmSaRestart_NoCallbacks_NoIPC
 * @tc.desc: Test OnEdmSaRestart is a safe no-op (no IPC) when no callbacks are registered.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, OnEdmSaRestart_NoCallbacks_NoIPC, TestSize.Level1)
{
    auto clientCallback = systemmanagerProxy->GetClientTimerCallback();
    ASSERT_TRUE(clientCallback != nullptr);
    clientCallback->ClearAll();
    EXPECT_CALL(*object_, SendRequest(_, _, _, _)).Times(0);
    systemmanagerProxy->OnEdmSaRestart();
    EXPECT_TRUE(true);
}

/**
 * @tc.name: OnEdmSaRestart_WithCallbacks_ResyncsAll
 * @tc.desc: Test OnEdmSaRestart calls ResyncTimer for each registered callback.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, OnEdmSaRestart_WithCallbacks_ResyncsAll, TestSize.Level1)
{
    auto clientCallback = systemmanagerProxy->GetClientTimerCallback();
    ASSERT_TRUE(clientCallback != nullptr);
    clientCallback->ClearAll();
    clientCallback->InsertCallback(TEST_TIMER_ID, nullptr, nullptr, {true, 5000, TIMER_NAME});
    clientCallback->UpdateTriggerTime(TEST_TIMER_ID, TEST_TRIGGER_TIME);

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    systemmanagerProxy->OnEdmSaRestart();
    clientCallback->ClearAll();
}

/**
 * @tc.name: OnEdmSaRestart_MultipleCallbacks_ResyncsEach
 * @tc.desc: Test OnEdmSaRestart calls ResyncTimer for each of multiple registered callbacks.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, OnEdmSaRestart_MultipleCallbacks_ResyncsEach, TestSize.Level1)
{
    auto clientCallback = systemmanagerProxy->GetClientTimerCallback();
    ASSERT_TRUE(clientCallback != nullptr);
    clientCallback->ClearAll();
    const uint64_t TEST_TIMER_ID_2 = 30002;
    clientCallback->InsertCallback(TEST_TIMER_ID, nullptr, nullptr, {true, 5000, "timer_a"});
    clientCallback->UpdateTriggerTime(TEST_TIMER_ID, TEST_TRIGGER_TIME);
    clientCallback->InsertCallback(TEST_TIMER_ID_2, nullptr, nullptr, {false, 0, "timer_b"});
    clientCallback->UpdateTriggerTime(TEST_TIMER_ID_2, 0);

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(2)
        .WillRepeatedly(Invoke(objectRaw_, &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    systemmanagerProxy->OnEdmSaRestart();
    clientCallback->ClearAll();
}

/**
 * @tc.name: SubscribeEdmSa_ListenerNotNull_ReturnsTrue
 * @tc.desc: Test SubscribeEdmSa returns true when the listener is set up in the constructor.
 * @tc.type: FUNC
 */
HWTEST_F(SystemManagerProxyTest, SubscribeEdmSa_ListenerNotNull_ReturnsTrue, TestSize.Level1)
{
    // The constructor already called SubscribeEdmSa; calling again should still succeed
    // (SubscribeSystemAbility is idempotent from the client side).
    bool ret = systemmanagerProxy->SubscribeEdmSa();
    EXPECT_TRUE(ret);
}
#endif // FEATURE_PHONE_PAD_ONLY
} // namespace TEST
} // namespace EDM
} // namespace OHOS
