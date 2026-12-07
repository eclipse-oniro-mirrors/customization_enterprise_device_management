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

#include <gtest/gtest.h>
#include <string>
#include <system_ability_definition.h>
#include <vector>

#include "application_manager_proxy.h"
#include "edm_constants.h"
#include "edm_sys_manager_mock.h"
#include "enterprise_device_mgr_stub_mock.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string ADMIN_PACKAGENAME = "com.edm.test.demo";
class ApplicationManagerProxyTest : public testing::Test {
protected:
    void SetUp() override;

    void TearDown() override;

    static void TearDownTestSuite(void);
    std::shared_ptr<ApplicationManagerProxy> applicationManagerProxy_ = nullptr;
    std::shared_ptr<EdmSysManager> edmSysManager_ = nullptr;
    sptr<EnterpriseDeviceMgrStubMock> object_ = nullptr;
};

void ApplicationManagerProxyTest::SetUp()
{
    applicationManagerProxy_ = ApplicationManagerProxy::GetApplicationManagerProxy();
    edmSysManager_ = std::make_shared<EdmSysManager>();
    object_ = new (std::nothrow) EnterpriseDeviceMgrStubMock();
    edmSysManager_->RegisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID, object_);
    Utils::SetEdmServiceEnable();
}

void ApplicationManagerProxyTest::TearDown()
{
    applicationManagerProxy_.reset();
    edmSysManager_->UnregisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID);
    object_ = nullptr;
    Utils::SetEdmServiceDisable();
}

void ApplicationManagerProxyTest::TearDownTestSuite()
{
    ASSERT_FALSE(Utils::GetEdmServiceState());
    std::cout << "EdmServiceState : " << Utils::GetEdmServiceState() << std::endl;
}

/**
 * @tc.name: TestAddDisallowedRunningBundlesSuc
 * @tc.desc: Test AddDisallowedRunningBundles success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, AddDisallowedRunningBundlesSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->AddDisallowedRunningBundles(admin, bundles, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestAddDisallowedRunningBundlesFail
 * @tc.desc: Test AddDisallowedRunningBundles without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, AddDisallowedRunningBundles, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    ErrCode ret = applicationManagerProxy_->AddDisallowedRunningBundles(admin, bundles, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveDisallowedRunningBundlesSuc
 * @tc.desc: Test RemoveDisallowedRunningBundles success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, RemoveDisallowedRunningBundlesSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->RemoveDisallowedRunningBundles(admin, bundles, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestRemoveDisallowedRunningBundlesFail
 * @tc.desc: Test RemoveDisallowedRunningBundles without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, RemoveDisallowedRunningBundlesFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    ErrCode ret = applicationManagerProxy_->RemoveDisallowedRunningBundles(admin, bundles, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDisallowedRunningBundlesSuc
 * @tc.desc: Test GetDisallowedRunningBundles success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetDisallowedRunningBundlesSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetDisallowedRunningBundles(admin, DEFAULT_USER_ID, bundles);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(bundles.size() == 1);
    ASSERT_TRUE(bundles[0] == RETURN_STRING);
}

/**
 * @tc.name: TestGetDisallowedRunningBundlesFail
 * @tc.desc: Test GetDisallowedRunningBundles without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetDisallowedRunningBundlesFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    ErrCode ret = applicationManagerProxy_->GetDisallowedRunningBundles(admin, DEFAULT_USER_ID, bundles);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: GetDisallowedRunningBundles_NullAdmin_Success
 * @tc.desc: Test GetDisallowedRunningBundles when admin is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetDisallowedRunningBundles_NullAdmin_Success, TestSize.Level1)
{
    std::vector<std::string> bundles;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetDisallowedRunningBundles(nullptr, DEFAULT_USER_ID, bundles, false);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(bundles.size() == 1);
    ASSERT_TRUE(bundles[0] == RETURN_STRING);
}

/**
 * @tc.name: TestAddAllowedRunningBundlesSuc
 * @tc.desc: Test DealAllowedRunningBundles success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, DealAddAllowedRunningBundlesSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->DealAllowedRunningBundles(admin, bundles, DEFAULT_USER_ID, true);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestAddAllowedRunningBundlesFail
 * @tc.desc: Test DealAllowedRunningBundles without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, DealAddAllowedRunningBundlesFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    ErrCode ret = applicationManagerProxy_->DealAllowedRunningBundles(admin, bundles, DEFAULT_USER_ID, true);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveAllowedRunningBundlesSuc
 * @tc.desc: Test DealAllowedRunningBundles success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, DealRemoveAllowedRunningBundlesSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->DealAllowedRunningBundles(admin, bundles, DEFAULT_USER_ID, false);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestRemoveAllowedRunningBundlesFail
 * @tc.desc: Test DealAllowedRunningBundles without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, DealRemoveAllowedRunningBundlesFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    ErrCode ret = applicationManagerProxy_->DealAllowedRunningBundles(admin, bundles, DEFAULT_USER_ID, false);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetAllowedRunningBundlesSuc
 * @tc.desc: Test GetAllowedRunningBundles success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetAllowedRunningBundlesSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetAllowedRunningBundles(data, bundles);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(bundles.size() == 1);
    ASSERT_TRUE(bundles[0] == RETURN_STRING);
}

/**
 * @tc.name: TestGetAllowedRunningBundlesFail
 * @tc.desc: Test GetAllowedRunningBundles without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetAllowedRunningBundlesFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<std::string> bundles = {ADMIN_PACKAGENAME};
    ErrCode ret = applicationManagerProxy_->GetAllowedRunningBundles(data, bundles);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddAutoStartAppsFail
 * @tc.desc: Test AddAutoStartApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddAutoStartAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> apps;
    data.WriteParcelable(&admin);
    data.WriteStringVector(apps);
    std::string errMessage;
    ErrCode ret = applicationManagerProxy_->AddOrRemoveAutoStartApps(data, true, errMessage);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddAutoStartAppsSuc
 * @tc.desc: Test AddAutoStartApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, AddAutoStartAppsSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> apps;
    data.WriteParcelable(&admin);
    data.WriteStringVector(apps);

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::string errMessage;
    ErrCode ret = applicationManagerProxy_->AddOrRemoveAutoStartApps(data, true, errMessage);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestRemoveAutoStartAppsFail
 * @tc.desc: Test RemoveAutoStartApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveAutoStartAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> apps;
    data.WriteParcelable(&admin);
    data.WriteStringVector(apps);
    std::string errMessage;
    ErrCode ret = applicationManagerProxy_->AddOrRemoveAutoStartApps(data, false, errMessage);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveAutoStartAppsSuc
 * @tc.desc: Test RemoveAutoStartApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveAutoStartAppsSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> apps;
    data.WriteParcelable(&admin);
    data.WriteStringVector(apps);
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::string errMessage;
    ErrCode ret = applicationManagerProxy_->AddOrRemoveAutoStartApps(data, false, errMessage);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetAutoStartAppsSuc
 * @tc.desc: Test GetAutoStartApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAutoStartAppsSuc, TestSize.Level1)
{
    MessageParcel data;
    std::vector<OHOS::EDM::EdmElementName> apps;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayEdmElementSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetAutoStartApps(data, apps);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(apps.size() == 1);
}

/**
 * @tc.name: TestGetAutoStartAppsFail
 * @tc.desc: Test GetAutoStartApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAutoStartAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<OHOS::EDM::EdmElementName> apps;
    ErrCode ret = applicationManagerProxy_->GetAutoStartApps(data, apps);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddFreezeExemptedAppsFail
 * @tc.desc: Test AddFreezeExemptedApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddFreezeExemptedAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<ApplicationInstance> freezeExemptedApps;

    ErrCode ret = applicationManagerProxy_->AddFreezeExemptedApps(admin, freezeExemptedApps);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddFreezeExemptedAppsSuc
 * @tc.desc: Test AddFreezeExemptedApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddFreezeExemptedAppsSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<ApplicationInstance> freezeExemptedApps;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->AddFreezeExemptedApps(admin, freezeExemptedApps);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestRemoveFreezeExemptedAppsFail
 * @tc.desc: Test RemoveFreezeExemptedApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveFreezeExemptedAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<ApplicationInstance> freezeExemptedApps;

    ErrCode ret = applicationManagerProxy_->RemoveFreezeExemptedApps(admin, freezeExemptedApps);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveFreezeExemptedAppsSuc
 * @tc.desc: Test RemoveFreezeExemptedApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveFreezeExemptedAppsSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<ApplicationInstance> freezeExemptedApps;
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->RemoveFreezeExemptedApps(admin, freezeExemptedApps);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetFreezeExemptedAppsSuc
 * @tc.desc: Test GetFreezeExemptedApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetFreezeExemptedAppsSuc, TestSize.Level1)
{
    MessageParcel data;
    std::vector<ApplicationInstance> freezeExemptedApps;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeAppInstanceVectorSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetFreezeExemptedApps(data, freezeExemptedApps);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(freezeExemptedApps.size(), 1);
    ASSERT_EQ(freezeExemptedApps[0].appIdentifier, TEST_APP_IDENTIFIER);
    ASSERT_EQ(freezeExemptedApps[0].bundleName, TEST_BUNDLE_NAME);
    ASSERT_EQ(freezeExemptedApps[0].accountId, TEST_APP_ACCOUNT_ID);
    ASSERT_EQ(freezeExemptedApps[0].appIndex, TEST_APP_INDEX);
}

/**
 * @tc.name: TestGetFreezeExemptedAppsReadFail
 * @tc.desc: Test GetFreezeExemptedApps when reply content is not a valid app instance vector.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetFreezeExemptedAppsReadFail, TestSize.Level1)
{
    MessageParcel data;
    std::vector<ApplicationInstance> freezeExemptedApps;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayElementSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetFreezeExemptedApps(data, freezeExemptedApps);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestGetFreezeExemptedAppsFail
 * @tc.desc: Test GetFreezeExemptedApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetFreezeExemptedAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<ApplicationInstance> freezeExemptedApps;
    ErrCode ret = applicationManagerProxy_->GetFreezeExemptedApps(data, freezeExemptedApps);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddKeepAliveAppsFail
 * @tc.desc: Test AddKeepAliveApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddKeepAliveAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> keepAliveApps;
    std::string retMessage;
    bool disallowModify = true;
    ErrCode ret = applicationManagerProxy_->AddKeepAliveApps(admin, keepAliveApps, disallowModify,
        DEFAULT_USER_ID, retMessage);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddKeepAliveAppsSuc
 * @tc.desc: Test AddKeepAliveApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddKeepAliveAppsSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> keepAliveApps;
    std::string retMessage;
    bool disallowModify = true;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->AddKeepAliveApps(admin, keepAliveApps,
        disallowModify, DEFAULT_USER_ID, retMessage);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestRemoveKeepAliveAppsFail
 * @tc.desc: Test RemoveKeepAliveApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveKeepAliveAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> keepAliveApps;
    ErrCode ret = applicationManagerProxy_->RemoveKeepAliveApps(admin, keepAliveApps, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveKeepAliveAppsSuc
 * @tc.desc: Test RemoveKeepAliveApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveKeepAliveAppsSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> keepAliveApps;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->RemoveKeepAliveApps(admin, keepAliveApps, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetKeepAliveAppsFail
 * @tc.desc: Test GetKeepAliveApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetKeepAliveAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<std::string> keepAliveApps;
    ErrCode ret = applicationManagerProxy_->GetKeepAliveApps(data, keepAliveApps);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetKeepAliveAppsSuc
 * @tc.desc: Test GetKeepAliveApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetKeepAliveAppsSuc, TestSize.Level1)
{
    MessageParcel data;
    std::vector<std::string> keepAliveApps;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetKeepAliveApps(data, keepAliveApps);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(keepAliveApps.size() == 1);
}

/**
 * @tc.name: TestSetKioskFeaturesFail
 * @tc.desc: Test SetKioskFeatures without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestSetKioskFeaturesFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<int32_t> apps;
    data.WriteParcelable(&admin);
    data.WriteInt32Vector(apps);

    ErrCode ret = applicationManagerProxy_->SetKioskFeatures(data);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetKioskFeaturesSuc
 * @tc.desc: Test SetKioskFeatures success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestSetKioskFeaturesSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<int32_t> apps;
    data.WriteParcelable(&admin);
    data.WriteInt32Vector(apps);

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->SetKioskFeatures(data);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetAllowedKioskAppsFail
 * @tc.desc: Test SetAllowedKioskApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestSetAllowedKioskAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundleNames;
    int32_t ret = applicationManagerProxy_->SetAllowedKioskApps(admin, bundleNames);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetAllowedKioskAppsSuc
 * @tc.desc: Test SetAllowedKioskApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestSetAllowedKioskAppsSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundleNames;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = applicationManagerProxy_->SetAllowedKioskApps(admin, bundleNames);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetAllowedKioskAppsFail
 * @tc.desc: Test GetAllowedKioskApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAllowedKioskAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<std::string> bundleNames;
    int32_t ret = applicationManagerProxy_->GetAllowedKioskApps(data, bundleNames);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetAllowedKioskAppsSuc
 * @tc.desc: Test GetAllowedKioskApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAllowedKioskAppsSuc, TestSize.Level1)
{
    MessageParcel data;
    std::vector<std::string> bundleNames;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = applicationManagerProxy_->GetAllowedKioskApps(data, bundleNames);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestIsAppKioskAllowedFail
 * @tc.desc: Test IsAppKioskAllowed without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestIsAppKioskAllowedFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    std::string bundleName;
    bool isAllowed = false;
    int32_t ret = applicationManagerProxy_->IsAppKioskAllowed(bundleName, isAllowed);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(!isAllowed);
}

/**
 * @tc.name: TestIsAppKioskAllowedSuc
 * @tc.desc: Test IsAppKioskAllowed success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestIsAppKioskAllowedSuc, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::string bundleName;
    bool isAllowed = false;
    int32_t ret = applicationManagerProxy_->IsAppKioskAllowed(bundleName, isAllowed);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestClearUpApplicationDataFail
 * @tc.desc: Test ClearUpApplicationData without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestClearUpApplicationDataFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    ClearUpApplicationDataParam param { ADMIN_PACKAGENAME, 0, 0 };
    int32_t ret = applicationManagerProxy_->ClearUpApplicationData(admin, param);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}
 
/**
 * @tc.name: TestClearUpApplicationDataSuc
 * @tc.desc: Test ClearUpApplicationData success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestClearUpApplicationDataSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ClearUpApplicationDataParam param { ADMIN_PACKAGENAME, 0, 0 };
    int32_t ret = applicationManagerProxy_->ClearUpApplicationData(admin, param);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestAddKeepAliveAppsWithDisallowModifyFail
 * @tc.desc: Test AddKeepAliveAppsWithDisallowModify without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddKeepAliveAppsWithDisallowModifyFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> keepAliveApps;
    bool disallowModify = false;
    std::string retMessage;
    ErrCode ret = applicationManagerProxy_->AddKeepAliveApps(admin, keepAliveApps, disallowModify,
        DEFAULT_USER_ID, retMessage);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddKeepAliveAppsWithDisallowModifySuc
 * @tc.desc: Test AddKeepAliveAppsWithDisallowModify success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddKeepAliveAppsWithDisallowModifySuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> keepAliveApps;
    bool disallowModify = false;
    std::string retMessage;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->AddKeepAliveApps(admin, keepAliveApps, disallowModify,
        DEFAULT_USER_ID, retMessage);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetKeepAliveAppDisallowModifyFail
 * @tc.desc: Test GetKeepAliveAppDisallowModify without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetKeepAliveAppDisallowModifyFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::string keepAliveApp;
    bool disallowModify;
    ErrCode ret = applicationManagerProxy_->IsModifyKeepAliveAppsDisallowed(admin, keepAliveApp,
        DEFAULT_USER_ID, disallowModify);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetKeepAliveAppDisallowModifySuc
 * @tc.desc: Test GetKeepAliveAppDisallowModify success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetKeepAliveAppDisallowModifySuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::string keepAliveApp;
    bool disallowModify;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->IsModifyKeepAliveAppsDisallowed(admin, keepAliveApp,
        DEFAULT_USER_ID, disallowModify);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(disallowModify);
}

/**
 * @tc.name: TestAddAutoStartAppsWithDisallowModifyFail
 * @tc.desc: Test AddAutoStartAppsWithDisallowModify without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddAutoStartAppsWithDisallowModifyFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> apps;
    bool disallowModify = false;
    data.WriteParcelable(&admin);
    data.WriteStringVector(apps);
    data.WriteBool(disallowModify);
    std::string errMessage;
    ErrCode ret = applicationManagerProxy_->AddOrRemoveAutoStartApps(data, true, errMessage);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}
 
/**
 * @tc.name: TestAddAutoStartAppsWithDisallowModifySuc
 * @tc.desc: Test AddAutoStartAppsWithDisallowModify success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddAutoStartAppsWithDisallowModifySuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> apps;
    bool disallowModify = false;
    data.WriteParcelable(&admin);
    data.WriteStringVector(apps);
    data.WriteBool(disallowModify);
 
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::string errMessage;
    ErrCode ret = applicationManagerProxy_->AddOrRemoveAutoStartApps(data, true, errMessage);
    ASSERT_TRUE(ret == ERR_OK);
}
 
/**
 * @tc.name: TestRemoveAutoStartAppsWithUserIdFail
 * @tc.desc: Test RemoveAutoStartAppsWithUserId without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveAutoStartAppsWithUserIdFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> apps;
    int32_t userId = 1;
    data.WriteParcelable(&admin);
    data.WriteStringVector(apps);
    data.WriteInt32(userId);
    std::string errMessage;
    ErrCode ret = applicationManagerProxy_->AddOrRemoveAutoStartApps(data, false, errMessage);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}
 
/**
 * @tc.name: TestRemoveAutoStartAppsWithUserIdSuc
 * @tc.desc: Test RemoveAutoStartAppsWithUserId success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveAutoStartAppsWithUserIdSuc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> apps;
    int32_t userId = 1;
    data.WriteParcelable(&admin);
    data.WriteStringVector(apps);
    data.WriteInt32(userId);
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::string errMessage;
    ErrCode ret = applicationManagerProxy_->AddOrRemoveAutoStartApps(data, false, errMessage);
    ASSERT_TRUE(ret == ERR_OK);
}
 
/**
 * @tc.name: TestGetAutoStartAppsWithUserIdSuc
 * @tc.desc: Test GetAutoStartAppsWithUserId success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAutoStartAppsWithUserIdSuc, TestSize.Level1)
{
    MessageParcel data;
    int32_t userId = 1;
    data.WriteInt32(userId);
    std::vector<OHOS::EDM::EdmElementName> apps;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayEdmElementSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetAutoStartApps(data, apps);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(apps.size() == 1);
}
 
/**
 * @tc.name: TestGetAutoStartAppsWithUserIdFail
 * @tc.desc: Test GetAutoStartAppsWithUserId without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAutoStartAppsWithUserIdFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    int32_t userId = 1;
    data.WriteInt32(userId);
    std::vector<OHOS::EDM::EdmElementName> apps;
    ErrCode ret = applicationManagerProxy_->GetAutoStartApps(data, apps);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}
 
/**
 * @tc.name: TestGetAutoStartAppDisallowModifyWithUserIdSuc
 * @tc.desc: Test GetAutoStartAppDisallowModifyWithUserId success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAutoStartAppDisallowModifyWithUserIdSuc, TestSize.Level1)
{
    MessageParcel data;
    int32_t userId = 1;
    data.WriteInt32(userId);
    bool disallowModify = false;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayElementSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->IsModifyAutoStartAppsDisallowed(data, disallowModify);
    ASSERT_TRUE(ret == ERR_OK);
}
 
/**
 * @tc.name: TestGetAutoStartAppDisallowModifyWithUserIdFail
 * @tc.desc: Test GetAutoStartAppDisallowModifyWithUserId without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAutoStartAppDisallowModifyWithUserIdFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    int32_t userId = 1;
    data.WriteInt32(userId);
    bool disallowModify = false;
    ErrCode ret = applicationManagerProxy_->IsModifyAutoStartAppsDisallowed(data, disallowModify);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetAbilityDisabledSuc
 * @tc.desc: Test SetAbilityDisabled func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestSetAbilityDisabledSuc, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    MessageParcel data;
    int32_t ret = applicationManagerProxy_->SetAbilityDisabled(data);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestSetAbilityDisabledFail
 * @tc.desc: Test SetAbilityDisabled func without enable edm service.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestSetAbilityDisabledFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    int32_t ret = applicationManagerProxy_->SetAbilityDisabled(data);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestIsAbilityDisabledSuc
 * @tc.desc: Test IsAbilityDisabled func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestIsAbilityDisabledSuc, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    MessageParcel data;
    bool isDisable = false;
    int32_t ret = applicationManagerProxy_->IsAbilityDisabled(data, isDisable);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_TRUE(isDisable);
}

/**
 * @tc.name: TestIsAbilityDisabledFail
 * @tc.desc: Test IsAbilityDisabled func without enable edm service.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestIsAbilityDisabledFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    bool isDisable = false;
    int32_t ret = applicationManagerProxy_->IsAbilityDisabled(data, isDisable);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestQueryTrafficStatsSuc
 * @tc.desc: Test QueryTrafficStats success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestQueryTrafficStatsSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    NetStatsNetwork networkInfo;
    networkInfo.bundleName = "com.test.app";
    networkInfo.appIndex = 0;
    networkInfo.accountId = 100;
    networkInfo.type = 0;
    networkInfo.startTime = 1000;
    networkInfo.endTime = 2000;
    networkInfo.simId = 12345;
    NetStatsInfo netStatsInfo;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeNetStatsInfoSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->QueryTrafficStats(admin, networkInfo, netStatsInfo);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(netStatsInfo.rxBytes, 0);
    ASSERT_EQ(netStatsInfo.txBytes, 0);
    ASSERT_EQ(netStatsInfo.rxPackets, 0);
    ASSERT_EQ(netStatsInfo.txPackets, 0);
}

/**
 * @tc.name: TestQueryTrafficStatsFail
 * @tc.desc: Test QueryTrafficStats without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestQueryTrafficStatsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    NetStatsNetwork networkInfo;
    networkInfo.bundleName = "com.test.app";
    networkInfo.appIndex = 0;
    networkInfo.accountId = 100;
    NetStatsInfo netStatsInfo;
    ErrCode ret = applicationManagerProxy_->QueryTrafficStats(admin, networkInfo, netStatsInfo);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestQueryBundleStatsInfosSuc
 * @tc.desc: Test QueryBundleStatsInfos success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestQueryBundleStatsInfosSuc, TestSize.Level1)
{
    std::vector<BundleStatsInfo> bundleStatsInfos;
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetBundleStatsInfos));
    
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    int64_t startTime = 0;
    int64_t endTime = 10000000;
    int32_t accountId = 100;
    
    data.WriteParcelable(&admin);
    data.WriteInt64(startTime);
    data.WriteInt64(endTime);
    data.WriteInt32(accountId);
    int32_t ret = applicationManagerProxy_->QueryBundleStatsInfos(data, bundleStatsInfos);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleStatsInfos.size(), 1);
    ASSERT_EQ(bundleStatsInfos[0].bundleName, "com.test.bundle");
    ASSERT_EQ(bundleStatsInfos[0].abilityInFgTotalTime, 100);
}

/**
 * @tc.name: TestQueryBundleStatsInfosFail
 * @tc.desc: Test QueryBundleStatsInfos without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestQueryBundleStatsInfosFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    std::vector<BundleStatsInfo> bundleStatsInfos;
    
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    int64_t startTime = 0;
    int64_t endTime = 10000000;
    int32_t accountId = 100;
    
    data.WriteParcelable(&admin);
    data.WriteInt64(startTime);
    data.WriteInt64(endTime);
    data.WriteInt32(accountId);
    int32_t ret = applicationManagerProxy_->QueryBundleStatsInfos(data, bundleStatsInfos);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestQueryBundleStatsInfosReplyFail
 * @tc.desc: Test QueryBundleStatsInfos when reply fail.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestQueryBundleStatsInfosReplyFail, TestSize.Level1)
{
    std::vector<BundleStatsInfo> bundleStatsInfos;
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    int64_t startTime = 0;
    int64_t endTime = 10000000;
    int32_t accountId = 100;
    
    data.WriteParcelable(&admin);
    data.WriteInt64(startTime);
    data.WriteInt64(endTime);
    data.WriteInt32(accountId);
    int32_t ret = applicationManagerProxy_->QueryBundleStatsInfos(data, bundleStatsInfos);
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestQueryBundleStatsInfosSizeOverLimit
 * @tc.desc: Test QueryBundleStatsInfos when size over limit.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestQueryBundleStatsInfosSizeOverLimit, TestSize.Level1)
{
    std::vector<BundleStatsInfo> bundleStatsInfos;
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicyExceedsMax));
    
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    int64_t startTime = 0;
    int64_t endTime = 10000000;
    int32_t accountId = 100;
    
    data.WriteParcelable(&admin);
    data.WriteInt64(startTime);
    data.WriteInt64(endTime);
    data.WriteInt32(accountId);
    int32_t ret = applicationManagerProxy_->QueryBundleStatsInfos(data, bundleStatsInfos);
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

#ifdef FEATURE_PC_ONLY
/**
 * @tc.name: TestAddDockAppSuc
 * @tc.desc: Test AddDockApp success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddDockAppSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::string bundleName = "com.test.app";
    std::string abilityName = "MainAbility";
    bool hasIndex = true;
    int32_t index = 0;
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->AddDockApp(admin, bundleName, abilityName, hasIndex, index);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestAddDockAppFail
 * @tc.desc: Test AddDockApp without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddDockAppFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::string bundleName = "com.test.app";
    std::string abilityName = "MainAbility";
    bool hasIndex = false;
    int32_t index = -1;
    
    ErrCode ret = applicationManagerProxy_->AddDockApp(admin, bundleName, abilityName, hasIndex, index);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveDockAppSuc
 * @tc.desc: Test RemoveDockApp success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveDockAppSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::string bundleName = "com.test.app";
    std::string abilityName = "MainAbility";
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->RemoveDockApp(admin, bundleName, abilityName);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestRemoveDockAppFail
 * @tc.desc: Test RemoveDockApp without enable edm service func.
 * @tc.type: {FUNC}
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveDockAppFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::string bundleName = "com.test.app";
    std::string abilityName = "MainAbility";
    
    ErrCode ret = applicationManagerProxy_->RemoveDockApp(admin, bundleName, abilityName);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDockAppsSuc
 * @tc.desc: Test GetDockApps success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetDockAppsSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<DockInfo> dockInfos;
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->GetDockApps(admin, dockInfos);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetDockAppsFail
 * @tc.desc: Test GetDockApps without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetDockAppsFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::vector<DockInfo> dockInfos;
    
    ErrCode ret = applicationManagerProxy_->GetDockApps(admin, dockInfos);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}
#endif

/**
 * @tc.name: TestGetApplicationWindowStatesSuc
 * @tc.desc: Test GetApplicationWindowStates success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetApplicationWindowStatesSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::string bundleName = "com.test.app";
    int32_t appIndex = 0;
    std::vector<WindowStateInfo> windowStateInfos;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeWindowStateVectorSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetApplicationWindowStates(admin, bundleName, appIndex,
        windowStateInfos);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(windowStateInfos.size(), 1);
    ASSERT_EQ(windowStateInfos[0].windowId, TEST_WINDOW_ID);
    ASSERT_EQ(windowStateInfos[0].state, WindowState::FOREGROUND);
    ASSERT_EQ(windowStateInfos[0].isOnDock, true);
    ASSERT_EQ(windowStateInfos[0].name, TEST_WINDOW_NAME);
}

/**
 * @tc.name: TestGetApplicationWindowStatesReadFail
 * @tc.desc: Test GetApplicationWindowStates when reply content is not a valid window state vector.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetApplicationWindowStatesReadFail, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::string bundleName = "com.test.app";
    int32_t appIndex = 0;
    std::vector<WindowStateInfo> windowStateInfos;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetApplicationWindowStates(admin, bundleName, appIndex,
        windowStateInfos);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestGetApplicationWindowStatesFail
 * @tc.desc: Test GetApplicationWindowStates without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetApplicationWindowStatesFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    std::string bundleName = "com.test.app";
    int32_t appIndex = 0;
    std::vector<WindowStateInfo> windowStateInfos;

    ErrCode ret = applicationManagerProxy_->GetApplicationWindowStates(admin, bundleName, appIndex,
        windowStateInfos);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetAllMainWindowStatesSuc
 * @tc.desc: Test GetAllMainWindowStates success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAllMainWindowStatesSuc, TestSize.Level1)
{
    MessageParcel data;
    std::vector<MainWindowStates> mainWindowStates;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeMainWindowStatesVectorSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetAllMainWindowStates(data, mainWindowStates);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(mainWindowStates.size(), 1);
    ASSERT_EQ(mainWindowStates[0].pid, TEST_WINDOW_ID);
    ASSERT_EQ(mainWindowStates[0].bundleName, TEST_WINDOW_NAME);
    ASSERT_EQ(mainWindowStates[0].state, WindowState::ACTIVE);
}

/**
 * @tc.name: TestGetAllMainWindowStatesReadFail
 * @tc.desc: Test GetAllMainWindowStates when reply content is not a valid main window states vector.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAllMainWindowStatesReadFail, TestSize.Level1)
{
    MessageParcel data;
    std::vector<MainWindowStates> mainWindowStates;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetAllMainWindowStates(data, mainWindowStates);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestGetAllMainWindowStatesFail
 * @tc.desc: Test GetAllMainWindowStates without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAllMainWindowStatesFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<MainWindowStates> mainWindowStates;

    ErrCode ret = applicationManagerProxy_->GetAllMainWindowStates(data, mainWindowStates);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetAllMainWindowStatesOversizeFail
 * @tc.desc: Test GetAllMainWindowStates when reply vector size exceeds the limit.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAllMainWindowStatesOversizeFail, TestSize.Level1)
{
    MessageParcel data;
    std::vector<MainWindowStates> mainWindowStates;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeMainWindowStatesOversizeVectorSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetAllMainWindowStates(data, mainWindowStates);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_TRUE(mainWindowStates.empty());
}

/**
 * @tc.name: TestGetAllMainWindowStatesInvalidStateFail
 * @tc.desc: Test GetAllMainWindowStates when reply contains an invalid window state.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetAllMainWindowStatesInvalidStateFail, TestSize.Level1)
{
    MessageParcel data;
    std::vector<MainWindowStates> mainWindowStates;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeMainWindowStatesInvalidStateSendRequestGetPolicy));
    ErrCode ret = applicationManagerProxy_->GetAllMainWindowStates(data, mainWindowStates);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_TRUE(mainWindowStates.empty());
}

#ifdef FEATURE_PHONE_PAD_ONLY
/**
 * @tc.name: TestAddHideLauncherIconSuc
 * @tc.desc: Test AddOrRemoveHideLauncherIcon success func when isAdd is true.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddHideLauncherIconSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundleNames = {"com.test.app1", "com.test.app2"};
    int32_t userId = DEFAULT_USER_ID;
    bool isAdd = true;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = applicationManagerProxy_->AddOrRemoveHideLauncherIcon(admin, userId, bundleNames, isAdd);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestAddHideLauncherIconFail
 * @tc.desc: Test AddOrRemoveHideLauncherIcon without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddHideLauncherIconFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundleNames = {"com.test.app1"};
    int32_t userId = DEFAULT_USER_ID;
    bool isAdd = true;

    int32_t ret = applicationManagerProxy_->AddOrRemoveHideLauncherIcon(admin, userId, bundleNames, isAdd);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveHideLauncherIconSuc
 * @tc.desc: Test AddOrRemoveHideLauncherIcon success func when isAdd is false.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveHideLauncherIconSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundleNames = {"com.test.app1", "com.test.app2"};
    int32_t userId = DEFAULT_USER_ID;
    bool isAdd = false;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = applicationManagerProxy_->AddOrRemoveHideLauncherIcon(admin, userId, bundleNames, isAdd);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestRemoveHideLauncherIconFail
 * @tc.desc: Test AddOrRemoveHideLauncherIcon without enable edm service func when isAdd is false.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestRemoveHideLauncherIconFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundleNames = {"com.test.app1"};
    int32_t userId = DEFAULT_USER_ID;
    bool isAdd = false;

    int32_t ret = applicationManagerProxy_->AddOrRemoveHideLauncherIcon(admin, userId, bundleNames, isAdd);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddHideLauncherIconEmptyBundleNamesSuc
 * @tc.desc: Test AddOrRemoveHideLauncherIcon with empty bundleNames.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddHideLauncherIconEmptyBundleNamesSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundleNames; // empty vector
    int32_t userId = DEFAULT_USER_ID;
    bool isAdd = true;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = applicationManagerProxy_->AddOrRemoveHideLauncherIcon(admin, userId, bundleNames, isAdd);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetHideLauncherIconWithAdminSuc
 * @tc.desc: Test GetHideLauncherIcon success func with admin.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetHideLauncherIconWithAdminSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t userId = DEFAULT_USER_ID;
    std::vector<std::string> bundleNames;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    int32_t ret = applicationManagerProxy_->GetHideLauncherIcon(&admin, userId, bundleNames);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleNames.size(), 1);
    ASSERT_EQ(bundleNames[0], RETURN_STRING);
}

/**
 * @tc.name: TestGetHideLauncherIconWithAdminFail
 * @tc.desc: Test GetHideLauncherIcon without enable edm service func with admin.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetHideLauncherIconWithAdminFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t userId = DEFAULT_USER_ID;
    std::vector<std::string> bundleNames;

    int32_t ret = applicationManagerProxy_->GetHideLauncherIcon(&admin, userId, bundleNames);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetHideLauncherIconWithoutAdminSuc
 * @tc.desc: Test GetHideLauncherIcon success func without admin (admin is nullptr).
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetHideLauncherIconWithoutAdminSuc, TestSize.Level1)
{
    int32_t userId = DEFAULT_USER_ID;
    std::vector<std::string> bundleNames;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    int32_t ret = applicationManagerProxy_->GetHideLauncherIcon(nullptr, userId, bundleNames);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleNames.size(), 1);
    ASSERT_EQ(bundleNames[0], RETURN_STRING);
}

/**
 * @tc.name: TestGetHideLauncherIconWithoutAdminFail
 * @tc.desc: Test GetHideLauncherIcon without enable edm service func without admin.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetHideLauncherIconWithoutAdminFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    int32_t userId = DEFAULT_USER_ID;
    std::vector<std::string> bundleNames;

    int32_t ret = applicationManagerProxy_->GetHideLauncherIcon(nullptr, userId, bundleNames);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetHideLauncherIconReplyFail
 * @tc.desc: Test GetHideLauncherIcon when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetHideLauncherIconReplyFail, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t userId = DEFAULT_USER_ID;
    std::vector<std::string> bundleNames;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = applicationManagerProxy_->GetHideLauncherIcon(&admin, userId, bundleNames);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestAddHideLauncherIconReplyFail
 * @tc.desc: Test AddOrRemoveHideLauncherIcon when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestAddHideLauncherIconReplyFail, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundleNames = {"com.test.app1"};
    int32_t userId = DEFAULT_USER_ID;
    bool isAdd = true;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = applicationManagerProxy_->AddOrRemoveHideLauncherIcon(admin, userId, bundleNames, isAdd);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}
#endif

/**
 * @tc.name: GetUserNonStopApps_MessageParcel_Suc
 * @tc.desc: Test GetUserNonStopApps with MessageParcel success.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetUserNonStopApps_MessageParcel_Suc, TestSize.Level1)
{
    MessageParcel data;
    std::vector<ApplicationInstance> userNonStopApps;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeAppInstanceVectorSendRequestGetPolicy));
    int32_t ret = applicationManagerProxy_->GetUserNonStopApps(data, userNonStopApps);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(userNonStopApps.size(), 1);
    ASSERT_EQ(userNonStopApps[0].appIdentifier, TEST_APP_IDENTIFIER);
    ASSERT_EQ(userNonStopApps[0].bundleName, TEST_BUNDLE_NAME);
    ASSERT_EQ(userNonStopApps[0].accountId, TEST_APP_ACCOUNT_ID);
    ASSERT_EQ(userNonStopApps[0].appIndex, TEST_APP_INDEX);
}

/**
 * @tc.name: GetUserNonStopApps_MessageParcel_ReadFail
 * @tc.desc: Test GetUserNonStopApps with MessageParcel when reply content is not a valid app instance vector.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetUserNonStopApps_MessageParcel_ReadFail, TestSize.Level1)
{
    MessageParcel data;
    std::vector<ApplicationInstance> userNonStopApps;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayElementSendRequestGetPolicy));
    int32_t ret = applicationManagerProxy_->GetUserNonStopApps(data, userNonStopApps);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: GetUserNonStopApps_MessageParcel_Fail
 * @tc.desc: Test GetUserNonStopApps with MessageParcel without edm service.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetUserNonStopApps_MessageParcel_Fail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<ApplicationInstance> userNonStopApps;
    int32_t ret = applicationManagerProxy_->GetUserNonStopApps(data, userNonStopApps);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: GetUserNonStopApps_MessageParcel_ReplyFail
 * @tc.desc: Test GetUserNonStopApps with MessageParcel when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetUserNonStopApps_MessageParcel_ReplyFail, TestSize.Level1)
{
    MessageParcel data;
    std::vector<ApplicationInstance> userNonStopApps;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = applicationManagerProxy_->GetUserNonStopApps(data, userNonStopApps);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: AddAllowedNotificationBundles_Suc
 * @tc.desc: Test AddAllowedNotificationBundles success.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, AddAllowedNotificationBundles_Suc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<std::string> bundleNames = {"com.test.app"};
    data.WriteStringVector(bundleNames);

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = applicationManagerProxy_->AddAllowedNotificationBundles(data);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: AddAllowedNotificationBundles_Fail
 * @tc.desc: Test AddAllowedNotificationBundles without edm service.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, AddAllowedNotificationBundles_Fail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<std::string> bundleNames = {"com.test.app"};
    data.WriteStringVector(bundleNames);

    int32_t ret = applicationManagerProxy_->AddAllowedNotificationBundles(data);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: RemoveAllowedNotificationBundles_Suc
 * @tc.desc: Test RemoveAllowedNotificationBundles success.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, RemoveAllowedNotificationBundles_Suc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<std::string> bundleNames = {"com.test.app"};
    data.WriteStringVector(bundleNames);

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = applicationManagerProxy_->RemoveAllowedNotificationBundles(data);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: RemoveAllowedNotificationBundles_Fail
 * @tc.desc: Test RemoveAllowedNotificationBundles without edm service.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, RemoveAllowedNotificationBundles_Fail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<std::string> bundleNames = {"com.test.app"};
    data.WriteStringVector(bundleNames);

    int32_t ret = applicationManagerProxy_->RemoveAllowedNotificationBundles(data);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: GetAllowedNotificationBundles_Suc
 * @tc.desc: Test GetAllowedNotificationBundles success.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetAllowedNotificationBundles_Suc, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<std::string> bundleNames;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    int32_t ret = applicationManagerProxy_->GetAllowedNotificationBundles(data, bundleNames);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleNames.size(), 1);
}

/**
 * @tc.name: GetAllowedNotificationBundles_Fail
 * @tc.desc: Test GetAllowedNotificationBundles without edm service.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetAllowedNotificationBundles_Fail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<std::string> bundleNames;

    int32_t ret = applicationManagerProxy_->GetAllowedNotificationBundles(data, bundleNames);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: GetAllowedNotificationBundles_ReplyFail
 * @tc.desc: Test GetAllowedNotificationBundles when reply returns error.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetAllowedNotificationBundles_ReplyFail, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    data.WriteParcelable(&admin);
    std::vector<std::string> bundleNames;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = applicationManagerProxy_->GetAllowedNotificationBundles(data, bundleNames);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: AddOrRemoveAutoStartApps_ErrorCode_ReadErrMessage
 * @tc.desc: Test AddOrRemoveAutoStartApps when return error code, should read errMessage.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, AddOrRemoveAutoStartApps_ErrorCode_ReadErrMessage, TestSize.Level1)
{
    MessageParcel data;
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> apps;
    data.WriteParcelable(&admin);
    data.WriteStringVector(apps);

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestParamError));
    std::string errMessage;
    ErrCode ret = applicationManagerProxy_->AddOrRemoveAutoStartApps(data, true, errMessage);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAM_ERROR);
    ASSERT_EQ(errMessage, RETURN_STRING);
}

/**
 * @tc.name: GetAutoStartApps_ParseFail_ReturnSystemAbnormally
 * @tc.desc: Test GetAutoStartApps when parse fails (string without slash).
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetAutoStartApps_ParseFail_ReturnSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    std::vector<OHOS::EDM::EdmElementName> apps;
    
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce([&](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteStringVector(std::vector<std::string>{"invalid_string_without_slash"});
            return 0;
        });
    ErrCode ret = applicationManagerProxy_->GetAutoStartApps(data, apps);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

#ifdef FEATURE_PC_ONLY
/**
 * @tc.name: AddDockApp_HasIndexFalse_Success
 * @tc.desc: Test AddDockApp when hasIndex is false.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, AddDockApp_HasIndexFalse_Success, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::string bundleName = "com.test.app";
    std::string abilityName = "MainAbility";
    bool hasIndex = false;
    int32_t index = -1;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    ErrCode ret = applicationManagerProxy_->AddDockApp(admin, bundleName, abilityName, hasIndex, index);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: GetDockApps_ParseFail_ReturnSystemAbnormally
 * @tc.desc: Test GetDockApps when ParseDockInfos returns false (invalid size).
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetDockApps_ParseFail_ReturnSystemAbnormally, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<DockInfo> dockInfos;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce([&](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32(-1);
            return 0;
        });
    ErrCode ret = applicationManagerProxy_->GetDockApps(admin, dockInfos);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: GetDockApps_SizeOverMax_ReturnSystemAbnormally
 * @tc.desc: Test GetDockApps when size exceeds max limit.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, GetDockApps_SizeOverMax_ReturnSystemAbnormally, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<DockInfo> dockInfos;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce([&](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32(EdmConstants::POLICIES_MAX_SIZE + 1);
            return 0;
        });
    ErrCode ret = applicationManagerProxy_->GetDockApps(admin, dockInfos);
    ASSERT_EQ(ret, EdmReturnErrCode::SYSTEM_ABNORMALLY);
}
#endif

/**
 * @tc.name: AddKeepAliveApps_ErrorCode_ReadRetMessage
 * @tc.desc: Test AddKeepAliveApps when return error code, should read retMessage.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, AddKeepAliveApps_ErrorCode_ReadRetMessage, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    std::vector<std::string> keepAliveApps;
    bool disallowModify = true;
    std::string retMessage;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestParamError));
    ErrCode ret = applicationManagerProxy_->AddKeepAliveApps(admin, keepAliveApps, disallowModify,
        DEFAULT_USER_ID, retMessage);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAM_ERROR);
    ASSERT_EQ(retMessage, RETURN_STRING);
}

/**
 * @tc.name: PublishFormToDesktop_Suc
 * @tc.desc: Test PublishFormToDesktop success func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, PublishFormToDesktop_Suc, TestSize.Level1)
{
    MessageParcel data;
    std::string formId;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy));
    int32_t ret = applicationManagerProxy_->PublishFormToDesktop(data, formId);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(formId, RETURN_STRING);
}

/**
 * @tc.name: PublishFormToDesktop_Fail
 * @tc.desc: Test PublishFormToDesktop without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, PublishFormToDesktop_Fail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::string formId;
    int32_t ret = applicationManagerProxy_->PublishFormToDesktop(data, formId);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: PublishFormToDesktop_ReplyFail
 * @tc.desc: Test PublishFormToDesktop when reply returns error, formId should not be read.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, PublishFormToDesktop_ReplyFail, TestSize.Level1)
{
    MessageParcel data;
    std::string formId;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    int32_t ret = applicationManagerProxy_->PublishFormToDesktop(data, formId);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_TRUE(formId.empty());
}

/**
 * @tc.name: PublishFormToDesktop_FormIdCorrect
 * @tc.desc: Test PublishFormToDesktop when reply contains a numeric formId string.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, PublishFormToDesktop_FormIdCorrect, TestSize.Level1)
{
    MessageParcel data;
    const std::string expectedFormId = "1234567890";
    std::string formId;

    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce([&](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteString(expectedFormId);
            return 0;
        });
    int32_t ret = applicationManagerProxy_->PublishFormToDesktop(data, formId);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(formId, expectedFormId);
}

/**
 * @tc.name: ExemptionResource_Apply_Suc
 * @tc.desc: Test ExemptionResource (apply/SET) success.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, ExemptionResource_Apply_Suc, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = applicationManagerProxy_->ExemptionResource(data, FuncOperateType::SET);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: ExemptionResource_Apply_Fail
 * @tc.desc: Test ExemptionResource (apply/SET) when edm service is disabled.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, ExemptionResource_Apply_Fail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    int32_t ret = applicationManagerProxy_->ExemptionResource(data, FuncOperateType::SET);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: ExemptionResource_Release_Suc
 * @tc.desc: Test ExemptionResource (release/REMOVE) success.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, ExemptionResource_Release_Suc, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = applicationManagerProxy_->ExemptionResource(data, FuncOperateType::REMOVE);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: ExemptionResource_Release_Fail
 * @tc.desc: Test ExemptionResource (release/REMOVE) when edm service is disabled.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, ExemptionResource_Release_Fail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    int32_t ret = applicationManagerProxy_->ExemptionResource(data, FuncOperateType::REMOVE);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetApplicationIconDataFail
 * @tc.desc: Test GetApplicationIconData without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetApplicationIconDataFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::string iconData;
    int32_t ret = applicationManagerProxy_->GetApplicationIconData(data, iconData);
    EXPECT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
    EXPECT_TRUE(iconData.empty());
}
 
/**
 * @tc.name: TestGetApplicationIconDataSuc
 * @tc.desc: Test GetApplicationIconData with edm service enabled.
 * @tc.type: FUNC
 */
HWTEST_F(ApplicationManagerProxyTest, TestGetApplicationIconDataSuc, TestSize.Level1)
{
    Utils::SetEdmServiceEnable();
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t, MessageParcel &, MessageParcel &reply, MessageOption &) {
            reply.WriteInt32(ERR_OK);
            reply.WriteInt32(static_cast<int32_t>(RETURN_STRING.size()));
            reply.WriteRawData(RETURN_STRING.data(), RETURN_STRING.size());
            return 0;
        }));
    MessageParcel data;
    std::string iconData;
    int32_t ret = applicationManagerProxy_->GetApplicationIconData(data, iconData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(iconData, RETURN_STRING);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
