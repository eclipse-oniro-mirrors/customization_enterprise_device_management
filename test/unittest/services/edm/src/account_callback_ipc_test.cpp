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

#define private public
#include "enterprise_admin_stub.h"
#undef private

#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include "callback_strategies.h"
#include "enterprise_admin_proxy.h"
#include "ienterprise_admin.h"
#include "mock/enterprise_admin_stub_mock.h"
#include "sms_receive_info.h"
#include "usb_device_info.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {

namespace {
constexpr int32_t TEST_SWITCHED_IN_ACCOUNT_ID = 102;
constexpr int32_t TEST_SWITCHED_OUT_ACCOUNT_ID = 100;
constexpr int32_t TEST_INHOUSE_ACCOUNT_ID = 7;
constexpr int32_t TEST_INHOUSE_STATUS = -3;
constexpr const char *TEST_INHOUSE_BUNDLE = "com.test.inhouse";
constexpr int32_t TEST_VIRTUAL_ACCOUNT_ID = 9;
constexpr int32_t TEST_VIRTUAL_STATUS = -5;
constexpr const char *TEST_VIRTUAL_BUNDLE = "com.test.virtual";
constexpr const char *TEST_VIRTUAL_ERR_MSG = "the virtual machine has not been started";
} // namespace

/* 记录 OnAccount 回调参数的最小 Stub 子类，用于验证 OnAccountInner 的 parcel 解析 */
class AccountRecordStub : public EnterpriseAdminStub {
public:
    bool OnAdmin(uint32_t code) override { return true; }

    bool OnBundle(uint32_t code, const std::string &bundleName, int32_t accountId) override { return true; }

    bool OnApp(uint32_t code, const std::string &bundleName) override { return true; }

    bool OnSystemUpdate(const UpdateInfo &updateInfo) override { return true; }

    bool OnAccount(uint32_t code, const int32_t accountId, const int32_t oldAccountId) override
    {
        lastCode_ = code;
        lastAccountId_ = accountId;
        lastOldAccountId_ = oldAccountId;
        return true;
    }

    bool OnKioskMode(uint32_t code, const std::string &bundleName, int32_t accountId) override { return true; }

    bool OnMarketAppsInstallStatusChanged(const std::string &bundleName, int32_t status) override { return true; }

    /* 记录虚拟应用安装结果回调参数，用于验证 OnVirtualAppInstallResultInner 的 parcel 解析 */
    bool OnVirtualAppInstallResult(const std::string &bundleName, int32_t accountId, int32_t status,
        const std::string &errMsg) override
    {
        lastVirtualBundleName_ = bundleName;
        lastVirtualAccountId_ = accountId;
        lastVirtualStatus_ = status;
        lastVirtualErrMsg_ = errMsg;
        return true;
    }

    /* 记录静默安装结果回调参数，用于验证 OnInhouseAppsInstallStatusChangedInner 的 parcel 解析 */
    bool OnInhouseAppsInstallStatusChanged(const std::string &bundleName, int32_t accountId,
        int32_t status) override
    {
        lastInhouseBundleName_ = bundleName;
        lastInhouseAccountId_ = accountId;
        lastInhouseStatus_ = status;
        return true;
    }

    bool OnDeviceAdmin(uint32_t code, const std::string &bundleName) override { return true; }

    bool OnLogCollected(bool isSuccess) override { return true; }

    bool OnKeyEvent(const std::string &keyEvent) override { return true; }

    bool OnStartupGuideCompleted(int32_t type) override { return true; }

    bool OnDeviceBootCompleted() override { return true; }

    bool OnAdminPolicyChanged(const PolicyChangedEvent &event) override { return true; }

    bool OnUnmountExternalStorageDevice(const ExternalStorageDeviceInfo &deviceInfo) override { return true; }

    bool OnPasswordFailed(int32_t cumulativeFailedCount, int32_t userId) override { return true; }

    bool OnSmsReceived(const SmsReceiveInfo &smsInfo) override { return true; }

    bool OnUsbDeviceAdded(const UsbDeviceInfo &usbDeviceInfo) override { return true; }

    bool OnNotificationReceived(const NotificationReceivedInfo &info) override { return true; }

    bool OnNetworkInterfaceStateChange(const std::string &interfaceName, int32_t state) override { return true; }

    uint32_t lastCode_ = 0;
    int32_t lastAccountId_ = 0;
    int32_t lastOldAccountId_ = 0;
    std::string lastInhouseBundleName_;
    int32_t lastInhouseAccountId_ = 0;
    int32_t lastInhouseStatus_ = 0;
    std::string lastVirtualBundleName_;
    int32_t lastVirtualAccountId_ = 0;
    int32_t lastVirtualStatus_ = 0;
    std::string lastVirtualErrMsg_;
};

class AccountCallbackIpcTest : public testing::Test {
protected:
    void SetUp() override
    {
    }

    void TearDown() override
    {
    }
};

/**
 * @tc.name: Test_OnAccountInner_LegacyParcel_OldAccountIdInvalid
 * @tc.desc: Test legacy protocol where Proxy only writes accountId: OnAccountInner must fall back
 *           to INVALID_ACCOUNT_ID so old-version Proxy keeps working.
 * @tc.type: FUNC
 */
HWTEST_F(AccountCallbackIpcTest, OnAccountInner_LegacyParcel_OldAccountIdInvalid, TestSize.Level1)
{
    AccountRecordStub stub;
    MessageParcel data;
    data.WriteInt32(TEST_SWITCHED_IN_ACCOUNT_ID);
    MessageParcel reply;
    ASSERT_TRUE(stub.OnAccountInner(IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED, data, reply));
    EXPECT_EQ(stub.lastCode_, static_cast<uint32_t>(IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED));
    EXPECT_EQ(stub.lastAccountId_, TEST_SWITCHED_IN_ACCOUNT_ID);
    EXPECT_EQ(stub.lastOldAccountId_, INVALID_ACCOUNT_ID);
}

/**
 * @tc.name: Test_OnAccountInner_NewParcel_BothAccountIds
 * @tc.desc: Test new protocol where Proxy writes accountId then oldAccountId: both values must be
 *           read in order. Also locks the documented parcel layout contract.
 * @tc.type: FUNC
 */
HWTEST_F(AccountCallbackIpcTest, OnAccountInner_NewParcel_BothAccountIds, TestSize.Level1)
{
    AccountRecordStub stub;
    MessageParcel data;
    data.WriteInt32(TEST_SWITCHED_IN_ACCOUNT_ID);
    data.WriteInt32(TEST_SWITCHED_OUT_ACCOUNT_ID);
    MessageParcel reply;
    ASSERT_TRUE(stub.OnAccountInner(IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED, data, reply));
    EXPECT_EQ(stub.lastAccountId_, TEST_SWITCHED_IN_ACCOUNT_ID);
    EXPECT_EQ(stub.lastOldAccountId_, TEST_SWITCHED_OUT_ACCOUNT_ID);
}

/**
 * @tc.name: Test_ProxyOnAccount_WritesBothAccountIds
 * @tc.desc: Test Proxy serialization path via AccountStrategy: parcel must contain accountId then
 *           oldAccountId in order, with the account-switched command code.
 * @tc.type: FUNC
 */
HWTEST_F(AccountCallbackIpcTest, ProxyOnAccount_WritesBothAccountIds, TestSize.Level1)
{
    auto strategy = std::make_shared<AccountStrategy>(IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED,
        TEST_SWITCHED_IN_ACCOUNT_ID, TEST_SWITCHED_OUT_ACCOUNT_ID);
    ASSERT_NE(strategy, nullptr);
    sptr<EnterpriseAdminStubMock> stubMock = new EnterpriseAdminStubMock();
    ASSERT_NE(stubMock, nullptr);
    uint32_t sentCode = 0;
    int32_t readAccountId = 0;
    int32_t readOldAccountId = 0;
    EXPECT_CALL(*stubMock, SendRequest).WillOnce(Invoke(
        [&](uint32_t code, MessageParcel &parcel, MessageParcel &, MessageOption &) -> int {
            sentCode = code;
            parcel.ReadInterfaceToken();
            readAccountId = parcel.ReadInt32();
            readOldAccountId = parcel.ReadInt32();
            return 0;
        }));
    sptr<EnterpriseAdminProxy> proxy = new EnterpriseAdminProxy(stubMock);
    ASSERT_NE(proxy, nullptr);
    EXPECT_TRUE(strategy->Execute(proxy));
    EXPECT_EQ(sentCode, static_cast<uint32_t>(IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED));
    EXPECT_EQ(readAccountId, TEST_SWITCHED_IN_ACCOUNT_ID);
    EXPECT_EQ(readOldAccountId, TEST_SWITCHED_OUT_ACCOUNT_ID);
}

/**
 * @tc.name: Test_OnInhouseInner_ReadsBundleAccountAndStatus
 * @tc.desc: Test the inhouse install-result parcel: OnInhouseAppsInstallStatusChangedInner must
 *           read bundleName, accountId and status in the order the Proxy writes them.
 * @tc.type: FUNC
 */
HWTEST_F(AccountCallbackIpcTest, OnInhouseInner_ReadsBundleAccountAndStatus, TestSize.Level1)
{
    AccountRecordStub stub;
    MessageParcel data;
    data.WriteString(TEST_INHOUSE_BUNDLE);
    data.WriteInt32(TEST_INHOUSE_ACCOUNT_ID);
    data.WriteInt32(TEST_INHOUSE_STATUS);
    MessageParcel reply;
    ASSERT_TRUE(stub.OnInhouseAppsInstallStatusChangedInner(
        IEnterpriseAdmin::COMMAND_ON_INHOUSE_INSTALL_STATUS_CHANGED, data, reply));
    EXPECT_EQ(stub.lastInhouseBundleName_, TEST_INHOUSE_BUNDLE);
    EXPECT_EQ(stub.lastInhouseAccountId_, TEST_INHOUSE_ACCOUNT_ID);
    EXPECT_EQ(stub.lastInhouseStatus_, TEST_INHOUSE_STATUS);
}

/**
 * @tc.name: Test_ProxyInhouseStrategy_WritesBundleAccountStatusInOrder
 * @tc.desc: Test Proxy serialization path via InhouseAppsInstallStatusChangedStrategy: parcel must
 *           contain bundleName, then accountId, then status, with the inhouse command code.
 * @tc.type: FUNC
 */
HWTEST_F(AccountCallbackIpcTest, ProxyInhouseStrategy_WritesBundleAccountStatusInOrder, TestSize.Level1)
{
    auto strategy = std::make_shared<InhouseAppsInstallStatusChangedStrategy>(
        TEST_INHOUSE_BUNDLE, TEST_INHOUSE_ACCOUNT_ID, TEST_INHOUSE_STATUS);
    ASSERT_NE(strategy, nullptr);
    sptr<EnterpriseAdminStubMock> stubMock = new EnterpriseAdminStubMock();
    ASSERT_NE(stubMock, nullptr);
    uint32_t sentCode = 0;
    std::string readBundleName;
    int32_t readAccountId = 0;
    int32_t readStatus = 0;
    EXPECT_CALL(*stubMock, SendRequest).WillOnce(Invoke(
        [&](uint32_t code, MessageParcel &parcel, MessageParcel &, MessageOption &) -> int {
            sentCode = code;
            parcel.ReadInterfaceToken();
            readBundleName = parcel.ReadString();
            readAccountId = parcel.ReadInt32();
            readStatus = parcel.ReadInt32();
            return 0;
        }));
    sptr<EnterpriseAdminProxy> proxy = new EnterpriseAdminProxy(stubMock);
    ASSERT_NE(proxy, nullptr);
    EXPECT_TRUE(strategy->Execute(proxy));
    EXPECT_EQ(sentCode, static_cast<uint32_t>(IEnterpriseAdmin::COMMAND_ON_INHOUSE_INSTALL_STATUS_CHANGED));
    EXPECT_EQ(readBundleName, TEST_INHOUSE_BUNDLE);
    EXPECT_EQ(readAccountId, TEST_INHOUSE_ACCOUNT_ID);
    EXPECT_EQ(readStatus, TEST_INHOUSE_STATUS);
}

/**
 * @tc.name: Test_OnVirtualInner_ReadsBundleAccountStatusAndErrMsg
 * @tc.desc: Test the virtual install-result parcel: OnVirtualAppInstallResultInner must read
 *           bundleName, accountId, status and errMsg in the order the Proxy writes them.
 * @tc.type: FUNC
 */
HWTEST_F(AccountCallbackIpcTest, OnVirtualInner_ReadsBundleAccountStatusAndErrMsg, TestSize.Level1)
{
    AccountRecordStub stub;
    MessageParcel data;
    data.WriteString(TEST_VIRTUAL_BUNDLE);
    data.WriteInt32(TEST_VIRTUAL_ACCOUNT_ID);
    data.WriteInt32(TEST_VIRTUAL_STATUS);
    data.WriteString(TEST_VIRTUAL_ERR_MSG);
    MessageParcel reply;
    ASSERT_TRUE(stub.OnVirtualAppInstallResultInner(
        IEnterpriseAdmin::COMMAND_ON_VIRTUAL_APP_INSTALL_RESULT, data, reply));
    EXPECT_EQ(stub.lastVirtualBundleName_, TEST_VIRTUAL_BUNDLE);
    EXPECT_EQ(stub.lastVirtualAccountId_, TEST_VIRTUAL_ACCOUNT_ID);
    EXPECT_EQ(stub.lastVirtualStatus_, TEST_VIRTUAL_STATUS);
    EXPECT_EQ(stub.lastVirtualErrMsg_, TEST_VIRTUAL_ERR_MSG);
}

/**
 * @tc.name: Test_ProxyVirtualStrategy_WritesBundleAccountStatusErrMsgInOrder
 * @tc.desc: Test Proxy serialization path via VirtualAppInstallResultStrategy: parcel must contain
 *           bundleName, accountId, status then errMsg, with the virtual install-result command code.
 * @tc.type: FUNC
 */
HWTEST_F(AccountCallbackIpcTest, ProxyVirtualStrategy_WritesBundleAccountStatusErrMsgInOrder, TestSize.Level1)
{
    auto strategy = std::make_shared<VirtualAppInstallResultStrategy>(
        TEST_VIRTUAL_BUNDLE, TEST_VIRTUAL_ACCOUNT_ID, TEST_VIRTUAL_STATUS, TEST_VIRTUAL_ERR_MSG);
    ASSERT_NE(strategy, nullptr);
    sptr<EnterpriseAdminStubMock> stubMock = new EnterpriseAdminStubMock();
    ASSERT_NE(stubMock, nullptr);
    uint32_t sentCode = 0;
    std::string readBundleName;
    int32_t readAccountId = 0;
    int32_t readStatus = 0;
    std::string readErrMsg;
    EXPECT_CALL(*stubMock, SendRequest).WillOnce(Invoke(
        [&](uint32_t code, MessageParcel &parcel, MessageParcel &, MessageOption &) -> int {
            sentCode = code;
            parcel.ReadInterfaceToken();
            readBundleName = parcel.ReadString();
            readAccountId = parcel.ReadInt32();
            readStatus = parcel.ReadInt32();
            readErrMsg = parcel.ReadString();
            return 0;
        }));
    sptr<EnterpriseAdminProxy> proxy = new EnterpriseAdminProxy(stubMock);
    ASSERT_NE(proxy, nullptr);
    EXPECT_TRUE(strategy->Execute(proxy));
    EXPECT_EQ(sentCode, static_cast<uint32_t>(IEnterpriseAdmin::COMMAND_ON_VIRTUAL_APP_INSTALL_RESULT));
    EXPECT_EQ(readBundleName, TEST_VIRTUAL_BUNDLE);
    EXPECT_EQ(readAccountId, TEST_VIRTUAL_ACCOUNT_ID);
    EXPECT_EQ(readStatus, TEST_VIRTUAL_STATUS);
    EXPECT_EQ(readErrMsg, TEST_VIRTUAL_ERR_MSG);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
