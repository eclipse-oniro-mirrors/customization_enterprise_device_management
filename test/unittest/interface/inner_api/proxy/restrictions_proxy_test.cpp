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

#include "restrictions_proxy.h"
#include "edm_sys_manager_mock.h"
#include "enterprise_device_mgr_stub_mock.h"
#include "func_code.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string ADMIN_PACKAGENAME = "com.edm.test.demo";
const std::string FEATURE_SNAPSHOT_SKIP = "snapshotSkip";
constexpr int32_t TEST_ACCOUNT_ID = 100;
class RestrictionsProxyTest : public testing::Test {
protected:
    void SetUp() override;

    void TearDown() override;

    static void TearDownTestSuite(void);
    std::shared_ptr<RestrictionsProxy> proxy_ = nullptr;
    std::shared_ptr<EdmSysManager> edmSysManager_ = nullptr;
    sptr<EnterpriseDeviceMgrStubMock> object_ = nullptr;
};

void RestrictionsProxyTest::SetUp()
{
    proxy_ = RestrictionsProxy::GetRestrictionsProxy();
    edmSysManager_ = std::make_shared<EdmSysManager>();
    object_ = new (std::nothrow) EnterpriseDeviceMgrStubMock();
    edmSysManager_->RegisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID, object_);
    Utils::SetEdmServiceEnable();
}

void RestrictionsProxyTest::TearDown()
{
    proxy_.reset();
    edmSysManager_->UnregisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID);
    object_ = nullptr;
    Utils::SetEdmServiceDisable();
}

void RestrictionsProxyTest::TearDownTestSuite()
{
    ASSERT_FALSE(Utils::GetEdmServiceState());
    std::cout << "EdmServiceState : " << Utils::GetEdmServiceState() << std::endl;
}

/**
 * @tc.name: TestSetDisallowedPolicySuc
 * @tc.desc: Test SetDisallowedPolicy success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicySuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetDisallowedPolicy(admin, true, EdmInterfaceCode::DISABLED_HDC);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetDisallowedPolicySuc_01
 * @tc.desc: Test SetDisallowedPolicy success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicySuc_01, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    data.WriteParcelable(&admin);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetDisallowedPolicy(data,  EdmInterfaceCode::DISABLED_HDC);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetDisallowedPolicyFail
 * @tc.desc: Test SetDisallowedPolicy without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t ret = proxy_->SetDisallowedPolicy(admin, true, EdmInterfaceCode::DISABLED_HDC);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetDisallowedPolicyFail_01
 * @tc.desc: Test SetDisallowedPolicy without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyFail_01, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    data.WriteParcelable(&admin);
    int32_t ret = proxy_->SetDisallowedPolicy(data, EdmInterfaceCode::DISABLED_HDC);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDisallowedPolicySuc
 * @tc.desc: Test GetDisallowedPolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicySuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicy(&admin, EdmInterfaceCode::DISABLED_HDC, result);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicySuc_01
 * @tc.desc: Test GetDisallowedPolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicySuc_01, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    data.WriteParcelable(&admin);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicy(data, EdmInterfaceCode::DISABLED_HDC, result);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicyFail
 * @tc.desc: Test GetDisallowedPolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicy(&admin, EdmInterfaceCode::DISABLED_HDC, result);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDisallowedPolicyFail_01
 * @tc.desc: Test GetDisallowedPolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyFail_01, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    MessageParcel data;
    data.WriteParcelable(&admin);
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicy(data, EdmInterfaceCode::DISABLED_HDC, result);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDisallowedPolicyNullptr
 * @tc.desc: Test GetDisallowedPolicy func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyNullptr, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicy(nullptr, EdmInterfaceCode::DISABLED_HDC, result);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetFingerprintAuthDisabledSuc
 * @tc.desc: Test SetFingerprintAuthDisabled success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetFingerprintAuthDisabledSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetFingerprintAuthDisabled(admin, false);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetFingerprintAuthDisabledFail
 * @tc.desc: Test SetFingerprintAuthDisabled without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetFingerprintAuthDisabledFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t ret = proxy_->SetFingerprintAuthDisabled(admin, false);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestIsFingerprintAuthDisabledSuc
 * @tc.desc: Test IsFingerprintAuthDisabled func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestIsFingerprintAuthDisabledSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = proxy_->IsFingerprintAuthDisabled(&admin, result);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestIsFingerprintAuthDisabledFail
 * @tc.desc: Test IsFingerprintAuthDisabled func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestIsFingerprintAuthDisabledFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool result = false;
    int32_t ret = proxy_->IsFingerprintAuthDisabled(&admin, result);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestIsFingerprintAuthDisabledNullptr
 * @tc.desc: Test IsFingerprintAuthDisabled func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestIsFingerprintAuthDisabledNullptr, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = proxy_->IsFingerprintAuthDisabled(nullptr, result);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestSetFingerprintAuthDisallowedPolicyForAccountSuc
 * @tc.desc: Test SetFingerprintAuthDisallowedPolicyForAccount success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetFingerprintAuthDisallowedPolicyForAccountSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetFingerprintAuthDisallowedPolicyForAccount(admin,
        EdmInterfaceCode::FINGERPRINT_AUTH, false, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetFingerprintAuthDisallowedPolicyForAccountFail
 * @tc.desc: Test SetFingerprintAuthDisallowedPolicyForAccount without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetFingerprintAuthDisallowedPolicyForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t ret = proxy_->SetFingerprintAuthDisallowedPolicyForAccount(admin,
        EdmInterfaceCode::FINGERPRINT_AUTH, false, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountSuc
 * @tc.desc: Test SetDisallowedPolicyForAccount success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetDisallowedPolicyForAccount(admin,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT, false, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountFail
 * @tc.desc: Test SetDisallowedPolicyForAccount without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t ret = proxy_->SetDisallowedPolicyForAccount(admin,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT, false, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountSuc_01
 * @tc.desc: Test SetDisallowedPolicyForAccount success func with PERMISSION_TAG_VERSION_23.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountSuc_01, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetDisallowedPolicyForAccount(admin,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT, false, EdmConstants::PERMISSION_TAG_VERSION_23, 100);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountFail_01
 * @tc.desc: Test SetDisallowedPolicyForAccount without enable edm service func with PERMISSION_TAG_VERSION_23.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountFail_01, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t ret = proxy_->SetDisallowedPolicyForAccount(admin,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT, false, EdmConstants::PERMISSION_TAG_VERSION_23, 100);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetFingerprintAuthDisallowedPolicyForAccountSuc
 * @tc.desc: Test GetFingerprintAuthDisallowedPolicyForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetFingerprintAuthDisallowedPolicyForAccountSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = true;
    int32_t ret = proxy_->GetFingerprintAuthDisallowedPolicyForAccount(&admin,
        EdmInterfaceCode::FINGERPRINT_AUTH, result, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetFingerprintAuthDisallowedPolicyForAccountFail
 * @tc.desc: Test GetFingerprintAuthDisallowedPolicyForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetFingerprintAuthDisallowedPolicyForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool result = false;
    int32_t ret = proxy_->GetFingerprintAuthDisallowedPolicyForAccount(&admin,
        EdmInterfaceCode::FINGERPRINT_AUTH, result, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetFingerprintAuthDisallowedPolicyForAccountNullptr
 * @tc.desc: Test GetFingerprintAuthDisallowedPolicyForAccount func with nullptr admin.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetFingerprintAuthDisallowedPolicyForAccountNullptr, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = proxy_->GetFingerprintAuthDisallowedPolicyForAccount(nullptr,
        EdmInterfaceCode::FINGERPRINT_AUTH, result, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountSuc
 * @tc.desc: Test GetDisallowedPolicyForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = true;
    int32_t ret = proxy_->GetDisallowedPolicyForAccount(&admin,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT, result, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountFail
 * @tc.desc: Test GetDisallowedPolicyForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccount(&admin,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT, result, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountNullptr
 * @tc.desc: Test GetDisallowedPolicyForAccount func with nullptr admin.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountNullptr, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccount(nullptr,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT, result, WITHOUT_PERMISSION_TAG, 100);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountSuc_01
 * @tc.desc: Test GetDisallowedPolicyForAccount func with PERMISSION_TAG_VERSION_23.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountSuc_01, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = true;
    int32_t ret = proxy_->GetDisallowedPolicyForAccount(&admin,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT, result, EdmConstants::PERMISSION_TAG_VERSION_23, 100);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountFail_01
 * @tc.desc: Test GetDisallowedPolicyForAccount func with PERMISSION_TAG_VERSION_23.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountFail_01, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccount(&admin,
        EdmInterfaceCode::DISABLE_USER_MTP_CLIENT, result, EdmConstants::PERMISSION_TAG_VERSION_23, 100);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddDisallowedListForAccountSuc
 * @tc.desc: Test AddDisallowedListForAccount success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestAddDisallowedListForAccountSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::vector<std::string> bundles;
    bundles.emplace_back("aaaa");
    bundles.emplace_back("bbbb");
    int32_t ret = proxy_->AddOrRemoveDisallowedListForAccount(admin, FEATURE_SNAPSHOT_SKIP, bundles, 100, true);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestRemoveDisallowedListForAccountSucc
 * @tc.desc: Test RemoveDisallowedListForAccount success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestRemoveDisallowedListForAccountSucc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    std::vector<std::string> bundles;
    bundles.emplace_back("aaaa");
    bundles.emplace_back("bbbb");
    int32_t ret = proxy_->AddOrRemoveDisallowedListForAccount(admin, FEATURE_SNAPSHOT_SKIP, bundles, 100, false);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestAddDisallowedListForAccountFail
 * @tc.desc: Test AddDisallowedListForAccount without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestAddDisallowedListForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundles;
    bundles.emplace_back("aaaa");
    bundles.emplace_back("bbbb");
    int32_t ret = proxy_->AddOrRemoveDisallowedListForAccount(admin, FEATURE_SNAPSHOT_SKIP, bundles, 100, true);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestRemoveDisallowedListForAccountFail
 * @tc.desc: Test RemoveDisallowedListForAccount without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestRemoveDisallowedListForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundles;
    bundles.emplace_back("aaaa");
    bundles.emplace_back("bbbb");
    int32_t ret = proxy_->AddOrRemoveDisallowedListForAccount(admin, FEATURE_SNAPSHOT_SKIP, bundles, 100, false);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestAddOrRemoveDisallowedListForAccountInvalidFeature
 * @tc.desc: Test AddOrRemoveDisallowedListForAccount with invalid feature.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestAddOrRemoveDisallowedListForAccountInvalidFeature, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundles;
    bundles.emplace_back("aaaa");
    int32_t ret = proxy_->AddOrRemoveDisallowedListForAccount(admin, "invalidFeature", bundles, 100, true);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestGetDisallowedListForAccountSuc
 * @tc.desc: Test GetDisallowedListForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedListForAccountSuc, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    std::vector<std::string> bundles;
    int32_t ret = proxy_->GetDisallowedListForAccount(admin, FEATURE_SNAPSHOT_SKIP, 100, bundles);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(bundles.size() == 1);
    ASSERT_TRUE(bundles[0] == RETURN_STRING);
}

/**
 * @tc.name: TestGetDisallowedListForAccountFail
 * @tc.desc: Test GetDisallowedListForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedListForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundles;
    int32_t ret = proxy_->GetDisallowedListForAccount(admin, FEATURE_SNAPSHOT_SKIP, 100, bundles);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDisallowedListForAccountInvalidFeature
 * @tc.desc: Test GetDisallowedListForAccount with invalid feature.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedListForAccountInvalidFeature, TestSize.Level1)
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    std::vector<std::string> bundles;
    int32_t ret = proxy_->GetDisallowedListForAccount(admin, "invalidFeature", 100, bundles);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAM_ERROR);
}

/**
 * @tc.name: TestSetUserRestrictionSuc
 * @tc.desc: Test SetUserRestriction success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetUserRestrictionSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetUserRestriction(admin, true, EdmInterfaceCode::DISALLOW_MODIFY_APN);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetUserRestrictionSuc_01
 * @tc.desc: Test SetUserRestriction success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetUserRestrictionSuc_01, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetUserRestriction(admin, false, EdmInterfaceCode::DISALLOW_MODIFY_APN);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetUserRestrictionFail
 * @tc.desc: Test SetUserRestriction without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetUserRestrictionFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t ret = proxy_->SetUserRestriction(admin, true, EdmInterfaceCode::DISALLOW_MODIFY_APN);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetUserRestrictedSuc
 * @tc.desc: Test GetUserRestricted success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetUserRestrictedSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool restricted = false;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    int32_t ret = proxy_->GetUserRestricted(&admin, EdmInterfaceCode::DISALLOW_MODIFY_ETHERNET_IP, restricted);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetUserRestrictedFail
 * @tc.desc: Test GetUserRestricted without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetUserRestrictedFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool restricted = false;
    int32_t ret = proxy_->GetUserRestricted(&admin, EdmInterfaceCode::DISALLOW_MODIFY_ETHERNET_IP, restricted);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetUserRestrictedNullptr
 * @tc.desc: Test GetUserRestricted func with nullptr admin.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetUserRestrictedNullptr, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool restricted = false;
    int32_t ret = proxy_->GetUserRestricted(nullptr, EdmInterfaceCode::DISALLOW_MODIFY_ETHERNET_IP, restricted);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(restricted);
}

/**
 * @tc.name: TestSetUserRestrictionForAccountSuc
 * @tc.desc: Test SetUserRestrictionForAccount success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetUserRestrictionForAccountSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetUserRestrictionForAccount(admin, 100,
        true, WITHOUT_PERMISSION_TAG, EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetUserRestrictionForAccountSuc_01
 * @tc.desc: Test SetUserRestrictionForAccount success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetUserRestrictionForAccountSuc_01, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetUserRestrictionForAccount(admin, 100,
        false, WITHOUT_PERMISSION_TAG, EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetUserRestrictionForAccountFail
 * @tc.desc: Test SetUserRestrictionForAccount without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetUserRestrictionForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t ret = proxy_->SetUserRestrictionForAccount(admin, 100,
        true, WITHOUT_PERMISSION_TAG, EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetUserRestrictionForAccountSuc_02
 * @tc.desc: Test SetUserRestrictionForAccount success func with PERMISSION_TAG_VERSION_23.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetUserRestrictionForAccountSuc_02, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetUserRestrictionForAccount(admin, 100,
        true, EdmConstants::PERMISSION_TAG_VERSION_23, EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestSetUserRestrictionForAccountFail_01
 * @tc.desc: Test SetUserRestrictionForAccount without enable edm service func with PERMISSION_TAG_VERSION_23.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetUserRestrictionForAccountFail_01, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    int32_t ret = proxy_->SetUserRestrictionForAccount(admin, 100,
        true, EdmConstants::PERMISSION_TAG_VERSION_23, EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetUserRestrictedForAccountSuc
 * @tc.desc: Test GetUserRestrictedForAccount success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetUserRestrictedForAccountSuc, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool restricted = false;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    int32_t ret = proxy_->GetUserRestrictedForAccount(&admin, 100,
        EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER, WITHOUT_PERMISSION_TAG, restricted);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetUserRestrictedForAccountFail
 * @tc.desc: Test GetUserRestrictedForAccount without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetUserRestrictedForAccountFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool restricted = false;
    int32_t ret = proxy_->GetUserRestrictedForAccount(&admin, 100,
        EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER, WITHOUT_PERMISSION_TAG, restricted);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetUserRestrictedForAccountNullptr
 * @tc.desc: Test GetUserRestrictedForAccount func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetUserRestrictedForAccountNullptr, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
    .Times(1)
    .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = proxy_->GetUserRestrictedForAccount(nullptr, 100,
        EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER, WITHOUT_PERMISSION_TAG, result);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetUserRestrictedForAccountSuc_01
 * @tc.desc: Test GetUserRestrictedForAccount success func with PERMISSION_TAG_VERSION_23.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetUserRestrictedForAccountSuc_01, TestSize.Level1)
{
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool restricted = false;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    int32_t ret = proxy_->GetUserRestrictedForAccount(&admin, 100,
        EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER, EdmConstants::PERMISSION_TAG_VERSION_23, restricted);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestGetUserRestrictedForAccountFail_01
 * @tc.desc: Test GetUserRestrictedForAccount without enable edm service func with PERMISSION_TAG_VERSION_23.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetUserRestrictedForAccountFail_01, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    OHOS::AppExecFwk::ElementName admin;
    admin.SetBundleName(ADMIN_PACKAGENAME);
    bool restricted = false;
    int32_t ret = proxy_->GetUserRestrictedForAccount(&admin, 100,
        EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER, EdmConstants::PERMISSION_TAG_VERSION_23, restricted);
    ASSERT_TRUE(ret == EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetDisallowedPolicyImplicitAdminSuc
 * @tc.desc: Test SetDisallowedPolicyImplicitAdmin success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyImplicitAdminSuc, TestSize.Level1)
{
    MessageParcel data;
    data.WriteBool(true);
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetDisallowedPolicyImplicitAdmin(data, EdmInterfaceCode::DISALLOW_POWER_SAVING_MODE);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestSetDisallowedPolicyImplicitAdminFail
 * @tc.desc: Test SetDisallowedPolicyImplicitAdmin without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyImplicitAdminFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    data.WriteBool(true);
    int32_t ret = proxy_->SetDisallowedPolicyImplicitAdmin(data, EdmInterfaceCode::DISALLOW_POWER_SAVING_MODE);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDisallowedPolicyImplicitAdminSuc
 * @tc.desc: Test GetDisallowedPolicyImplicitAdmin success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyImplicitAdminSuc, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyImplicitAdmin(data,
        EdmInterfaceCode::DISALLOW_POWER_SAVING_MODE, result);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicyImplicitAdminReadBoolFail
 * @tc.desc: Test GetDisallowedPolicyImplicitAdmin when the reply contains no bool.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyImplicitAdminReadBoolFail, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyWithoutBool));
    bool result = true;
    int32_t ret = proxy_->GetDisallowedPolicyImplicitAdmin(data,
        EdmInterfaceCode::DISALLOW_POWER_SAVING_MODE, result);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicyImplicitAdminFail
 * @tc.desc: Test GetDisallowedPolicyImplicitAdmin without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyImplicitAdminFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyImplicitAdmin(data,
        EdmInterfaceCode::DISALLOW_POWER_SAVING_MODE, result);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountImplicitAdminSuc
 * @tc.desc: Test SetDisallowedPolicyForAccountImplicitAdmin success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountImplicitAdminSuc, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID, true,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountImplicitAdminFail
 * @tc.desc: Test SetDisallowedPolicyForAccountImplicitAdmin without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountImplicitAdminFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    int32_t ret = proxy_->SetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID, true,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountImplicitAdminSuc
 * @tc.desc: Test GetDisallowedPolicyForAccountImplicitAdmin success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountImplicitAdminSuc, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE, static_cast<int32_t>(QueryPolicy::SELF), result);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountImplicitAdminFail
 * @tc.desc: Test GetDisallowedPolicyForAccountImplicitAdmin without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountImplicitAdminFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE, static_cast<int32_t>(QueryPolicy::SELF), result);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountImplicitAdminWithQueryPolicySelf
 * @tc.desc: Test GetDisallowedPolicyForAccountImplicitAdmin writes the account id and the SELF query policy
 *           into the request parcel.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountImplicitAdminWithQueryPolicySelf, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyForAccountImplicitAdmin));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE, static_cast<int32_t>(QueryPolicy::SELF), result);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_TRUE(result);
    ASSERT_EQ(object_->accountId_, TEST_ACCOUNT_ID);
    ASSERT_EQ(object_->queryPolicy_, static_cast<int32_t>(QueryPolicy::SELF));
    ASSERT_EQ(object_->interfaceToken_, std::u16string(u"ohos.edm.IEnterpriseDeviceMgr"));
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountImplicitAdminWithQueryPolicyAll
 * @tc.desc: Test GetDisallowedPolicyForAccountImplicitAdmin writes the ALL query policy into the request parcel.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountImplicitAdminWithQueryPolicyAll, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyForAccountImplicitAdmin));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE, static_cast<int32_t>(QueryPolicy::ALL), result);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_TRUE(result);
    ASSERT_EQ(object_->accountId_, TEST_ACCOUNT_ID);
    ASSERT_EQ(object_->queryPolicy_, static_cast<int32_t>(QueryPolicy::ALL));
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountImplicitAdminWithFreeWindow
 * @tc.desc: Test SetDisallowedPolicyForAccountImplicitAdmin with the free window policy code of an account feature.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountImplicitAdminWithFreeWindow, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy));
    int32_t ret = proxy_->SetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID, false,
        EdmInterfaceCode::DISALLOWED_FREE_WINDOW);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountImplicitAdminWithParcelContent
 * @tc.desc: Test SetDisallowedPolicyForAccountImplicitAdmin writes the account id, the disallow flag and the
 *           interface token into the request parcel.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountImplicitAdminWithParcelContent, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicyForAccountImplicitAdmin));
    int32_t ret = proxy_->SetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID, true,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE);
    ASSERT_EQ(ret, ERR_OK);
    // The account id and the disallow flag have to reach the server in the request parcel.
    ASSERT_EQ(object_->accountId_, TEST_ACCOUNT_ID);
    ASSERT_TRUE(object_->disallow_);
    ASSERT_EQ(object_->interfaceToken_, std::u16string(u"ohos.edm.IEnterpriseDeviceMgr"));
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountImplicitAdminWithDisallowFalse
 * @tc.desc: Test SetDisallowedPolicyForAccountImplicitAdmin writes the disallow flag as false when the policy is
 *           released.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountImplicitAdminWithDisallowFalse, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicyForAccountImplicitAdmin));
    int32_t ret = proxy_->SetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID, false,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(object_->accountId_, TEST_ACCOUNT_ID);
    ASSERT_FALSE(object_->disallow_);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountImplicitAdminWithSetFuncCode
 * @tc.desc: Test SetDisallowedPolicyForAccountImplicitAdmin builds the set func code from the policy code.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountImplicitAdminWithSetFuncCode, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicyForAccountImplicitAdmin));
    int32_t ret = proxy_->SetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID, true,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE);
    ASSERT_EQ(ret, ERR_OK);
    uint32_t expectedFuncCode = POLICY_FUNC_CODE_NEW((uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE);
    ASSERT_EQ(object_->code_, expectedFuncCode);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountImplicitAdminWithIpcFail
 * @tc.desc: Test SetDisallowedPolicyForAccountImplicitAdmin reports a timeout when the IPC request fails.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountImplicitAdminWithIpcFail, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestReturnFail));
    int32_t ret = proxy_->SetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID, true,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountImplicitAdminWithIpcFail
 * @tc.desc: Test GetDisallowedPolicyForAccountImplicitAdmin reports a timeout when the IPC request fails.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountImplicitAdminWithIpcFail, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyForAccountImplicitAdminFail));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE, static_cast<int32_t>(QueryPolicy::SELF), result);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountImplicitAdminWithSystemAbnormally
 * @tc.desc: Test GetDisallowedPolicyForAccountImplicitAdmin maps a SYSTEM_ABNORMALLY reply to a timeout.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountImplicitAdminWithSystemAbnormally, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicySystemAbnormally));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE, static_cast<int32_t>(QueryPolicy::SELF), result);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountImplicitAdminWithGetFuncCode
 * @tc.desc: Test GetDisallowedPolicyForAccountImplicitAdmin builds the get func code from the policy code.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountImplicitAdminWithGetFuncCode, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyForAccountImplicitAdmin));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE, static_cast<int32_t>(QueryPolicy::SELF), result);
    ASSERT_EQ(ret, ERR_OK);
    uint32_t expectedFuncCode = POLICY_FUNC_CODE_NEW((uint32_t)FuncOperateType::GET,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE);
    ASSERT_EQ(object_->code_, expectedFuncCode);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountImplicitAdminWithDisallowFalse
 * @tc.desc: Test GetDisallowedPolicyForAccountImplicitAdmin returns the disallow state reported by the server.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountImplicitAdminWithDisallowFalse, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicySystemAbnormally));
    bool result = true;
    int32_t ret = proxy_->GetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID,
        EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE, static_cast<int32_t>(QueryPolicy::SELF), result);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    // The result must not be overwritten by the failed request.
    ASSERT_TRUE(result);
}

/**
 * @tc.name: TestSetDisallowedPolicyForAccountImplicitAdminAppLock
 * @tc.desc: Test SetDisallowedPolicyForAccountImplicitAdmin with the app lock policy code, the request parcel
 *           carries the account id and the disallow flag and the func code is built from DISALLOW_APP_LOCK.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestSetDisallowedPolicyForAccountImplicitAdminAppLock, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicyForAccountImplicitAdmin));
    int32_t ret = proxy_->SetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID, true,
        EdmInterfaceCode::DISALLOW_APP_LOCK);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(object_->accountId_, TEST_ACCOUNT_ID);
    ASSERT_TRUE(object_->disallow_);
    uint32_t expectedFuncCode = POLICY_FUNC_CODE_NEW((uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::DISALLOW_APP_LOCK);
    ASSERT_EQ(object_->code_, expectedFuncCode);
}

/**
 * @tc.name: TestGetDisallowedPolicyForAccountImplicitAdminAppLock
 * @tc.desc: Test GetDisallowedPolicyForAccountImplicitAdmin with the app lock policy code, the request parcel
 *           carries the account id and the ALL query policy and the func code is built from DISALLOW_APP_LOCK.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetDisallowedPolicyForAccountImplicitAdminAppLock, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyForAccountImplicitAdmin));
    bool result = false;
    int32_t ret = proxy_->GetDisallowedPolicyForAccountImplicitAdmin(TEST_ACCOUNT_ID,
        EdmInterfaceCode::DISALLOW_APP_LOCK, static_cast<int32_t>(QueryPolicy::ALL), result);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_TRUE(result);
    ASSERT_EQ(object_->accountId_, TEST_ACCOUNT_ID);
    ASSERT_EQ(object_->queryPolicy_, static_cast<int32_t>(QueryPolicy::ALL));
    uint32_t expectedFuncCode = POLICY_FUNC_CODE_NEW((uint32_t)FuncOperateType::GET,
        EdmInterfaceCode::DISALLOW_APP_LOCK);
    ASSERT_EQ(object_->code_, expectedFuncCode);
}

/**
 * @tc.name: TestGetArrayStringPolicyImplicitAdminSuc
 * @tc.desc: Test GetArrayStringPolicyImplicitAdmin success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetArrayStringPolicyImplicitAdminSuc, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    std::vector<std::string> result;
    int32_t ret = proxy_->GetArrayStringPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST, result);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_TRUE(result.size() == 1);
    ASSERT_TRUE(result[0] == RETURN_STRING);
}

/**
 * @tc.name: TestGetArrayStringPolicyImplicitAdminWithSystemAbnormally
 * @tc.desc: Test GetArrayStringPolicyImplicitAdmin maps a SYSTEM_ABNORMALLY reply to a timeout.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetArrayStringPolicyImplicitAdminWithSystemAbnormally, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy));
    std::vector<std::string> result;
    int32_t ret = proxy_->GetArrayStringPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST, result);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_TRUE(result.empty());
}

/**
 * @tc.name: TestGetArrayStringPolicyImplicitAdminFail
 * @tc.desc: Test GetArrayStringPolicyImplicitAdmin without enable edm service func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetArrayStringPolicyImplicitAdminFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<std::string> result;
    int32_t ret = proxy_->GetArrayStringPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST, result);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: TestGetArrayStringPolicyImplicitAdminSuc
 * @tc.desc: Test GetArrayStringPolicyImplicitAdmin success func.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetArrayStringPolicyImplicitAdminSuc, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(),
            &EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy));
    std::vector<std::string> result;
    int32_t ret = proxy_->GetArrayStringPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST, result);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(result.size(), 1);
    ASSERT_EQ(result[0], RETURN_STRING);
}

/**
 * @tc.name: TestGetArrayStringPolicyImplicitAdminGetPolicyFail
 * @tc.desc: Test GetArrayStringPolicyImplicitAdmin returns the error from GetPolicyNew when EDM is disabled.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetArrayStringPolicyImplicitAdminGetPolicyFail, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    MessageParcel data;
    std::vector<std::string> result;
    int32_t ret = proxy_->GetArrayStringPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST, result);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
    ASSERT_TRUE(result.empty());
}

/**
 * @tc.name: TestGetArrayStringPolicyImplicitAdminReadVectorFail
 * @tc.desc: Test GetArrayStringPolicyImplicitAdmin returns EXECUTE_TIME_OUT when the reply has no string vector.
 * @tc.type: FUNC
 */
HWTEST_F(RestrictionsProxyTest, TestGetArrayStringPolicyImplicitAdminReadVectorFail, TestSize.Level1)
{
    MessageParcel data;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequest));
    std::vector<std::string> result;
    int32_t ret = proxy_->GetArrayStringPolicyImplicitAdmin(data,
        EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST, result);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_TRUE(result.empty());
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
