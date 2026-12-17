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
#include <unistd.h>
#include <algorithm>
#include <string>
#include <system_ability_definition.h>
#include <vector>

#include "directory_ex.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "edm_sys_manager_mock.h"
#include "enterprise_device_mgr_proxy.h"
#include "enterprise_device_mgr_stub_mock.h"
#include "func_code.h"
#include "utils.h"
#include "virtual_manager_proxy.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
class VirtualManagerProxyConstantsTest : public testing::Test {
protected:
    void SetUp() override {};

    void TearDown() override {};
};

/**
 * @tc.name: VirtualManagerPolicyInterfaceCodes
 * @tc.desc: Verify interface codes of virtual app install control policies.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyConstantsTest, VirtualManagerPolicyInterfaceCodes, TestSize.Level1)
{
    EXPECT_EQ(static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS), 1248U);
    EXPECT_EQ(static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS), 1249U);
    EXPECT_EQ(static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS), 1250U);
}

/**
 * @tc.name: VirtualManagerPolicyNames
 * @tc.desc: Verify policy names of virtual app install control policies.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyConstantsTest, VirtualManagerPolicyNames, TestSize.Level1)
{
    EXPECT_TRUE(std::string(PolicyName::POLICY_DISALLOWED_UNINSTALL_APPS) == "disallowed_uninstall_apps");
    EXPECT_TRUE(std::string(PolicyName::POLICY_DISALLOWED_INSTALL_APPS) == "disallowed_install_apps");
    EXPECT_TRUE(std::string(PolicyName::POLICY_ALLOWED_INSTALL_APPS) == "allowed_install_apps");
}

/**
 * @tc.name: VirtualManagerPermission
 * @tc.desc: Verify permission of virtual app install control policies.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyConstantsTest, VirtualManagerPermission, TestSize.Level1)
{
    EXPECT_TRUE(std::string(EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL) ==
        "ohos.permission.ENTERPRISE_MANAGE_VIRTUAL");
}

/**
 * @tc.name: VirtualInstallAppsMaxSize
 * @tc.desc: Verify the max file count limit of installVirtualApp is fixed to the contract value 20.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyConstantsTest, VirtualInstallAppsMaxSize, TestSize.Level1)
{
    EXPECT_EQ(EdmConstants::VIRTUAL_INSTALL_APPS_MAX_SIZE, 20U);
}

/**
 * @tc.name: SimulatorNotStartedErrcodeContract
 * @tc.desc: Verify the declared errcode VIRTUAL_MACHINE_NOT_STARTED is fixed to the contract value 9201088.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyConstantsTest, SimulatorNotStartedErrcodeContract, TestSize.Level1)
{
    EXPECT_EQ(EdmReturnErrCode::VIRTUAL_MACHINE_NOT_STARTED, 9201088U);
}

/**
 * @tc.name: InstallAppPackageNumberUpperLimitErrcodeContract
 * @tc.desc: Verify the declared errcode INSTALL_APP_PACKAGE_NUMBER_UPPER_LIMIT is fixed to the
 *           contract value 9201089.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyConstantsTest, InstallAppPackageNumberUpperLimitErrcodeContract, TestSize.Level1)
{
    EXPECT_EQ(EdmReturnErrCode::INSTALL_APP_PACKAGE_NUMBER_UPPER_LIMIT, 9201089U);
}

class VirtualManagerProxyTest : public testing::Test {
protected:
    void SetUp() override;
    void TearDown() override;
    std::shared_ptr<VirtualManagerProxy> virtualManagerProxy_ = nullptr;
    std::shared_ptr<EdmSysManager> edmSysManager_ = nullptr;
    sptr<EnterpriseDeviceMgrStubMock> object_ = nullptr;
};

void VirtualManagerProxyTest::SetUp()
{
    EnterpriseDeviceMgrProxy::GetInstance();
    edmSysManager_ = std::make_shared<EdmSysManager>();
    object_ = new (std::nothrow) EnterpriseDeviceMgrStubMock();
    edmSysManager_->RegisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID, object_);
    Utils::SetEdmServiceEnable();
    virtualManagerProxy_ = VirtualManagerProxy::GetVirtualManagerProxy();
}

void VirtualManagerProxyTest::TearDown()
{
    virtualManagerProxy_ = nullptr;
    EnterpriseDeviceMgrProxy::DestroyInstance();
    edmSysManager_->UnregisterSystemAbilityOfRemoteObject(ENTERPRISE_DEVICE_MANAGER_SA_ID);
    object_ = nullptr;
    Utils::SetEdmServiceDisable();
}

/**
 * @tc.name: FunccodeAssembleTest
 * @tc.desc: Verify funccode assembly of virtual app policies on the NEW channel:
 *           NewFlag(bit22) set, operate type and policy code fields correct for SET/REMOVE/GET.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, FunccodeAssembleTest, TestSize.Level1)
{
    uint32_t capturedCode = 0;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(5)
        .WillRepeatedly(Invoke([&capturedCode](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) {
            capturedCode = code;
            reply.WriteInt32(ERR_OK);
            reply.WriteStringVector(std::vector<std::string> {TEST_BUNDLE_NAME});
            return 0;
        }));
    MessageParcel data;
    std::vector<std::string> apps;

    ASSERT_EQ(virtualManagerProxy_->AddOrRemoveDisallowedInstallApps(data, FuncOperateType::SET), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::DISALLOWED_INSTALL_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::SET));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS));

    ASSERT_EQ(virtualManagerProxy_->AddOrRemoveAllowedInstallApps(data, FuncOperateType::REMOVE), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE),
        EdmInterfaceCode::ALLOWED_INSTALL_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::REMOVE));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS));

    ASSERT_EQ(virtualManagerProxy_->GetDisallowedInstallApps(EdmConstants::DEFAULT_USER_ID,
        QueryPolicy::SELF, apps), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::DISALLOWED_INSTALL_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::GET));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS));
    ASSERT_EQ(apps.size(), 1U);
    ASSERT_EQ(apps[0], TEST_BUNDLE_NAME);

    apps.clear();
    ASSERT_EQ(virtualManagerProxy_->GetAllowedInstallApps(EdmConstants::DEFAULT_USER_ID,
        QueryPolicy::SELF, apps), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::ALLOWED_INSTALL_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::GET));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS));
    ASSERT_EQ(apps.size(), 1U);

    /* R4: MessageParcel 重载与显式参数重载走同一 funccode 通道 */
    apps.clear();
    MessageParcel parcelData;
    parcelData.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    parcelData.WriteInt32(static_cast<int32_t>(QueryPolicy::SELF));
    ASSERT_EQ(virtualManagerProxy_->GetAllowedInstallApps(parcelData, apps), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::ALLOWED_INSTALL_APPS));
    ASSERT_EQ(apps.size(), 1U);
    ASSERT_EQ(apps[0], TEST_BUNDLE_NAME);
}

/**
 * @tc.name: GetPolicySaUnavailableTest
 * @tc.desc: Verify GetDisallowedInstallApps returns EXECUTE_TIME_OUT(9200016) when the EDM
 *           service request fails, matching the GetPolicyNew normalization of an unavailable
 *           service (LoadAndGetEdmService null and SendRequest failure both map to 9200016).
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, GetPolicySaUnavailableTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    std::vector<std::string> apps;
    int32_t ret = virtualManagerProxy_->GetDisallowedInstallApps(EdmConstants::DEFAULT_USER_ID,
        QueryPolicy::SELF, apps);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_EQ(ret, 9200016);
    ASSERT_TRUE(apps.empty());
}

/**
 * @tc.name: SetPolicyIpcFailTest
 * @tc.desc: Verify AddOrRemoveDisallowedInstallApps returns EXECUTE_TIME_OUT(9200016)
 *           when SendRequest fails on the SET path.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, SetPolicyIpcFailTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    MessageParcel data;
    int32_t ret = virtualManagerProxy_->AddOrRemoveDisallowedInstallApps(data, FuncOperateType::SET);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_EQ(ret, 9200016);
}

/**
 * @tc.name: DisallowedUninstallAppsFunccodeAssembleTest
 * @tc.desc: Verify funccode assembly of disallowed uninstall apps policy on the NEW channel:
 *           NewFlag(bit22) set, operate type and policy code fields correct for SET/REMOVE/GET.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, DisallowedUninstallAppsFunccodeAssembleTest, TestSize.Level1)
{
    uint32_t capturedCode = 0;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(4)
        .WillRepeatedly(Invoke([&capturedCode](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) {
            capturedCode = code;
            reply.WriteInt32(ERR_OK);
            reply.WriteStringVector(std::vector<std::string> {TEST_BUNDLE_NAME});
            return 0;
        }));
    MessageParcel data;

    /* SET path: AddDisallowedUninstallApps */
    ASSERT_EQ(virtualManagerProxy_->AddDisallowedUninstallApps(data), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::SET));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS));

    /* REMOVE path: RemoveDisallowedUninstallApps */
    ASSERT_EQ(virtualManagerProxy_->RemoveDisallowedUninstallApps(data), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE),
        EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::REMOVE));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS));

    /* GET path: GetDisallowedUninstallApps(data, reply) */
    MessageParcel reply;
    ASSERT_EQ(virtualManagerProxy_->GetDisallowedUninstallApps(data, reply), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::GET));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS));

    /* GET path: GetDisallowedUninstallAppSync — same funccode channel */
    std::vector<std::string> packageNames;
    ASSERT_EQ(virtualManagerProxy_->GetDisallowedUninstallAppSync(packageNames,
        EdmConstants::DEFAULT_USER_ID), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS));
    ASSERT_EQ(packageNames.size(), 1U);
    ASSERT_EQ(packageNames[0], TEST_BUNDLE_NAME);
}

/**
 * @tc.name: AddDisallowedUninstallAppsIpcFailTest
 * @tc.desc: Verify AddDisallowedUninstallApps returns EXECUTE_TIME_OUT(9200016) when SendRequest fails.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, AddDisallowedUninstallAppsIpcFailTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    MessageParcel data;
    int32_t ret = virtualManagerProxy_->AddDisallowedUninstallApps(data);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_EQ(ret, 9200016);
}

/**
 * @tc.name: RemoveDisallowedUninstallAppsIpcFailTest
 * @tc.desc: Verify RemoveDisallowedUninstallApps returns EXECUTE_TIME_OUT(9200016) when SendRequest fails.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, RemoveDisallowedUninstallAppsIpcFailTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    MessageParcel data;
    int32_t ret = virtualManagerProxy_->RemoveDisallowedUninstallApps(data);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_EQ(ret, 9200016);
}

/**
 * @tc.name: GetDisallowedUninstallAppsIpcFailTest
 * @tc.desc: Verify GetDisallowedUninstallApps returns EXECUTE_TIME_OUT(9200016) when the EDM
 *           service request fails on the GET path.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, GetDisallowedUninstallAppsIpcFailTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    MessageParcel data;
    MessageParcel reply;
    int32_t ret = virtualManagerProxy_->GetDisallowedUninstallApps(data, reply);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_EQ(ret, 9200016);
}

/**
 * @tc.name: GetDisallowedUninstallAppSyncIpcFailTest
 * @tc.desc: Verify GetDisallowedUninstallAppSync returns EXECUTE_TIME_OUT(9200016) when
 *           SendRequest fails.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, GetDisallowedUninstallAppSyncIpcFailTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    std::vector<std::string> packageNames;
    int32_t ret = virtualManagerProxy_->GetDisallowedUninstallAppSync(packageNames,
        EdmConstants::DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_EQ(ret, 9200016);
    ASSERT_TRUE(packageNames.empty());
}

/**
 * @tc.name: GetDisallowedUninstallAppSyncSuccessTest
 * @tc.desc: Verify GetDisallowedUninstallAppSync returns ERR_OK and populates packageNames
 *           from the reply string vector on the success path.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, GetDisallowedUninstallAppSyncSuccessTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(ERR_OK);
            reply.WriteStringVector(std::vector<std::string> {TEST_BUNDLE_NAME, "com.edm.test.demo2"});
            return 0;
        }));
    std::vector<std::string> packageNames;
    int32_t ret = virtualManagerProxy_->GetDisallowedUninstallAppSync(packageNames,
        EdmConstants::DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(packageNames.size(), 2U);
    /* GetPolicy sorts and deduplicates the result */
    EXPECT_TRUE(std::find(packageNames.begin(), packageNames.end(), TEST_BUNDLE_NAME) != packageNames.end());
    EXPECT_TRUE(std::find(packageNames.begin(), packageNames.end(), "com.edm.test.demo2") != packageNames.end());
}

namespace {
const std::string TEST_INSTALL_HAP_PATH = "/data/test/resource/enterprise_device_management/hap/right.hap";
const std::string TEST_INSTALL_INVALID_PATH = "/data/not/exist/virtual_app.hap";
constexpr int32_t TEST_INSTALL_ACCOUNT_ID = 100;
const std::u16string RUNNING_APPS_DESCRIPTOR = u"ohos.edm.IEnterpriseDeviceMgr";
constexpr int32_t RUNNING_APPS_USER_ID = 100;
} // namespace

/**
 * @tc.name: InstallVirtualAppFunccodeAndParcelLayoutTest
 * @tc.desc: Verify InstallVirtualApp opens each filePath and packs accountId/paths/fdCount/fds, then sends
 *           POLICY_FUNC_CODE_NEW(SET, VIRTUAL_INSTALL=1251) on the NEW channel and returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, InstallVirtualAppFunccodeAndParcelLayoutTest, TestSize.Level1)
{
    std::string expectedRealPath;
    ASSERT_TRUE(PathToRealPath(TEST_INSTALL_HAP_PATH, expectedRealPath));
    uint32_t capturedCode = 0;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([&capturedCode, &expectedRealPath](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) {
            capturedCode = code;
            std::u16string token = data.ReadInterfaceToken();
            EXPECT_EQ(token, u"ohos.edm.IEnterpriseDeviceMgr");
            EXPECT_EQ(data.ReadInt32(), TEST_INSTALL_ACCOUNT_ID);
            std::vector<std::string> paths;
            EXPECT_TRUE(data.ReadStringVector(&paths));
            EXPECT_EQ(paths.size(), 1U);
            if (!paths.empty()) {
                EXPECT_EQ(paths[0], expectedRealPath);
            }
            EXPECT_EQ(data.ReadInt32(), 1);
            int32_t fd = data.ReadFileDescriptor();
            EXPECT_GE(fd, 0);
            if (fd >= 0) {
                close(fd);
            }
            reply.WriteInt32(ERR_OK);
            return 0;
        }));
    std::vector<std::string> filePaths {TEST_INSTALL_HAP_PATH};
    ASSERT_EQ(virtualManagerProxy_->InstallVirtualApp(filePaths, TEST_INSTALL_ACCOUNT_ID), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::VIRTUAL_INSTALL));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::SET));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::VIRTUAL_INSTALL));
    ASSERT_EQ(static_cast<uint32_t>(EdmInterfaceCode::VIRTUAL_INSTALL), 1251U);
}

/**
 * @tc.name: InstallVirtualAppEmptyPathsTest
 * @tc.desc: Empty filePaths is rejected with declared errcode 9201072 (invalid path)
 *           without any IPC request.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, InstallVirtualAppEmptyPathsTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _)).Times(0);
    std::vector<std::string> filePaths;
    int32_t ret = virtualManagerProxy_->InstallVirtualApp(filePaths, TEST_INSTALL_ACCOUNT_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::INVALID_PATH);
    ASSERT_EQ(ret, 9201072);
}

/**
 * @tc.name: InstallVirtualAppInvalidPathTest
 * @tc.desc: Non-existent filePath is rejected with declared errcode 9201072 (invalid path)
 *           without any IPC request.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, InstallVirtualAppInvalidPathTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _)).Times(0);
    std::vector<std::string> filePaths {TEST_INSTALL_INVALID_PATH};
    int32_t ret = virtualManagerProxy_->InstallVirtualApp(filePaths, TEST_INSTALL_ACCOUNT_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::INVALID_PATH);
    ASSERT_EQ(ret, 9201072);
}

/**
 * @tc.name: InstallVirtualAppMaxCountBoundaryTest
 * @tc.desc: filePaths count exactly equal to VIRTUAL_INSTALL_APPS_MAX_SIZE(20) passes the limit
 *           check: all files are opened and packed with fdCount=20 and matching fd entries.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, InstallVirtualAppMaxCountBoundaryTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            data.ReadInterfaceToken();
            data.ReadInt32();
            std::vector<std::string> paths;
            EXPECT_TRUE(data.ReadStringVector(&paths));
            EXPECT_EQ(paths.size(), static_cast<size_t>(EdmConstants::VIRTUAL_INSTALL_APPS_MAX_SIZE));
            int32_t fdCount = data.ReadInt32();
            EXPECT_EQ(fdCount, static_cast<int32_t>(EdmConstants::VIRTUAL_INSTALL_APPS_MAX_SIZE));
            for (int32_t i = 0; i < fdCount; i++) {
                int32_t fd = data.ReadFileDescriptor();
                EXPECT_GE(fd, 0);
                if (fd >= 0) {
                    close(fd);
                }
            }
            reply.WriteInt32(ERR_OK);
            return 0;
        }));
    std::vector<std::string> filePaths(EdmConstants::VIRTUAL_INSTALL_APPS_MAX_SIZE, TEST_INSTALL_HAP_PATH);
    ASSERT_EQ(virtualManagerProxy_->InstallVirtualApp(filePaths, TEST_INSTALL_ACCOUNT_ID), ERR_OK);
}

/**
 * @tc.name: InstallVirtualAppTooManyPathsTest
 * @tc.desc: filePaths exceeding VIRTUAL_INSTALL_APPS_MAX_SIZE(20) is rejected with declared
 *           errcode 9201089 (install app package number upper limit) without opening any file
 *           or IPC request.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, InstallVirtualAppTooManyPathsTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _)).Times(0);
    std::vector<std::string> filePaths(EdmConstants::VIRTUAL_INSTALL_APPS_MAX_SIZE + 1, TEST_INSTALL_HAP_PATH);
    int32_t ret = virtualManagerProxy_->InstallVirtualApp(filePaths, TEST_INSTALL_ACCOUNT_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::INSTALL_APP_PACKAGE_NUMBER_UPPER_LIMIT);
    ASSERT_EQ(ret, 9201089);
}

/**
 * @tc.name: InstallVirtualAppErrcodePassthroughTest
 * @tc.desc: Declared errcode 9200016 passes through from the service without proxy-side
 *           transformation (errcodes are owned by the plugin/service side).
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, InstallVirtualAppErrcodePassthroughTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(static_cast<int32_t>(EdmReturnErrCode::EXECUTE_TIME_OUT));
            return 0;
        }));
    std::vector<std::string> filePaths {TEST_INSTALL_HAP_PATH};
    int32_t ret = virtualManagerProxy_->InstallVirtualApp(filePaths, TEST_INSTALL_ACCOUNT_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_EQ(ret, 9200016);
}

/**
 * @tc.name: DisallowedRunningAppsSetRemoveParcelOrderTest
 * @tc.desc: Verify AddOrRemoveDisallowedRunningApps assembles a NEW funcCode carrying policy code 1253
 *           with SET/REMOVE and forwards the parcel packed in the 1249 precedent field order (InterfaceToken,
 *           Int32 userId, StringVector apps) unchanged to SendRequest.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, DisallowedRunningAppsSetRemoveParcelOrderTest, TestSize.Level1)
{
    uint32_t capturedCode = 0;
    std::u16string capturedToken;
    int32_t capturedUserId = -1;
    std::vector<std::string> capturedApps;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(2)
        .WillRepeatedly(Invoke([&capturedCode, &capturedToken, &capturedUserId, &capturedApps](
            uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            capturedCode = code;
            data.RewindRead(0);
            capturedToken = data.ReadInterfaceToken();
            data.ReadInt32(capturedUserId);
            data.ReadStringVector(&capturedApps);
            reply.WriteInt32(ERR_OK);
            return 0;
        }));
    std::vector<std::string> expectedApps = {TEST_BUNDLE_NAME, TEST_APP_IDENTIFIER};

    MessageParcel data;
    data.WriteInterfaceToken(RUNNING_APPS_DESCRIPTOR);
    data.WriteInt32(RUNNING_APPS_USER_ID);
    data.WriteStringVector(expectedApps);
    ASSERT_EQ(virtualManagerProxy_->AddOrRemoveDisallowedRunningApps(data, FuncOperateType::SET), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_TRUE(POLICY_FLAG(capturedCode));
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::SET));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    ASSERT_EQ(static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_RUNNING_APPS), 1253U);
    ASSERT_EQ(capturedToken, RUNNING_APPS_DESCRIPTOR);
    ASSERT_EQ(capturedUserId, RUNNING_APPS_USER_ID);
    ASSERT_EQ(capturedApps, expectedApps);

    capturedUserId = -1;
    capturedApps.clear();
    MessageParcel removeData;
    removeData.WriteInterfaceToken(RUNNING_APPS_DESCRIPTOR);
    removeData.WriteInt32(RUNNING_APPS_USER_ID);
    removeData.WriteStringVector(expectedApps);
    ASSERT_EQ(virtualManagerProxy_->AddOrRemoveDisallowedRunningApps(removeData, FuncOperateType::REMOVE), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::REMOVE));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    ASSERT_EQ(capturedToken, RUNNING_APPS_DESCRIPTOR);
    ASSERT_EQ(capturedUserId, RUNNING_APPS_USER_ID);
    ASSERT_EQ(capturedApps, expectedApps);
}

/**
 * @tc.name: DisallowedRunningAppsGetParcelReplyTest
 * @tc.desc: Verify GetDisallowedRunningApps(MessageParcel&) sends a GET funcCode carrying policy code 1253 and parses
 *           the reply (Int32 errcode + StringVector) symmetric to the 1249 precedent.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, DisallowedRunningAppsGetParcelReplyTest, TestSize.Level1)
{
    uint32_t capturedCode = 0;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke([&capturedCode](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) {
            capturedCode = code;
            reply.WriteInt32(ERR_OK);
            reply.WriteStringVector(std::vector<std::string> {TEST_BUNDLE_NAME, TEST_APP_IDENTIFIER});
            return 0;
        }));
    MessageParcel data;
    data.WriteInterfaceToken(RUNNING_APPS_DESCRIPTOR);
    data.WriteInt32(RUNNING_APPS_USER_ID);
    data.WriteInt32(static_cast<int32_t>(QueryPolicy::SELF));
    std::vector<std::string> apps;
    ASSERT_EQ(virtualManagerProxy_->GetDisallowedRunningApps(data, apps), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_TRUE(POLICY_FLAG(capturedCode));
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::GET));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    ASSERT_EQ(apps.size(), 2U);
    ASSERT_EQ(apps[0], TEST_BUNDLE_NAME);
    ASSERT_EQ(apps[1], TEST_APP_IDENTIFIER);
}

/**
 * @tc.name: DisallowedRunningAppsGetExplicitOverloadTest
 * @tc.desc: Verify GetDisallowedRunningApps(userId, queryPolicy, apps) packs InterfaceToken,
 *           Int32 userId and Int32 queryPolicy then delegates to the MessageParcel overload.
 *           Invalid QueryPolicy values fall back to SELF in the addon framework
 *           (QueryPolicyArgToData), so proxy-level coverage asserts SELF/ALL packing (AC-3.3/EB-4).
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, DisallowedRunningAppsGetExplicitOverloadTest, TestSize.Level1)
{
    uint32_t capturedCode = 0;
    std::u16string capturedToken;
    int32_t capturedUserId = -1;
    int32_t capturedQueryPolicy = -1;
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(2)
        .WillRepeatedly(Invoke([&capturedCode, &capturedToken, &capturedUserId, &capturedQueryPolicy](
            uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            capturedCode = code;
            data.RewindRead(0);
            capturedToken = data.ReadInterfaceToken();
            data.ReadInt32(capturedUserId);
            data.ReadInt32(capturedQueryPolicy);
            reply.WriteInt32(ERR_OK);
            reply.WriteStringVector(std::vector<std::string> {TEST_BUNDLE_NAME});
            return 0;
        }));

    std::vector<std::string> apps;
    ASSERT_EQ(virtualManagerProxy_->GetDisallowedRunningApps(RUNNING_APPS_USER_ID,
        QueryPolicy::SELF, apps), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    ASSERT_EQ(FUNC_TO_NEW_FLAG(capturedCode), 1U);
    ASSERT_TRUE(POLICY_FLAG(capturedCode));
    ASSERT_EQ(FUNC_TO_OPERATE(capturedCode), static_cast<uint32_t>(FuncOperateType::GET));
    ASSERT_EQ(FUNC_TO_POLICY(capturedCode), static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    ASSERT_EQ(capturedToken, RUNNING_APPS_DESCRIPTOR);
    ASSERT_EQ(capturedUserId, RUNNING_APPS_USER_ID);
    ASSERT_EQ(capturedQueryPolicy, static_cast<int32_t>(QueryPolicy::SELF));
    ASSERT_EQ(apps.size(), 1U);
    ASSERT_EQ(apps[0], TEST_BUNDLE_NAME);

    apps.clear();
    capturedUserId = -1;
    capturedQueryPolicy = -1;
    ASSERT_EQ(virtualManagerProxy_->GetDisallowedRunningApps(RUNNING_APPS_USER_ID,
        QueryPolicy::ALL, apps), ERR_OK);
    ASSERT_EQ(capturedCode, POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    ASSERT_EQ(capturedToken, RUNNING_APPS_DESCRIPTOR);
    ASSERT_EQ(capturedUserId, RUNNING_APPS_USER_ID);
    ASSERT_EQ(capturedQueryPolicy, static_cast<int32_t>(QueryPolicy::ALL));
    ASSERT_EQ(apps.size(), 1U);
    ASSERT_EQ(apps[0], TEST_BUNDLE_NAME);
}

/**
 * @tc.name: DisallowedRunningAppsSetIpcFailTest
 * @tc.desc: Verify AddOrRemoveDisallowedRunningApps returns EXECUTE_TIME_OUT(9200016)
 *           when SendRequest fails on the SET path, matching the 1249 precedent error mapping.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, DisallowedRunningAppsSetIpcFailTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    MessageParcel data;
    int32_t ret = virtualManagerProxy_->AddOrRemoveDisallowedRunningApps(data, FuncOperateType::SET);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_EQ(ret, 9200016);
}

/**
 * @tc.name: InstallVirtualAppEdmDisabledTest
 * @tc.desc: InstallVirtualApp returns ADMIN_INACTIVE(9200001) when the edm service is disabled.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, InstallVirtualAppEdmDisabledTest, TestSize.Level1)
{
    Utils::SetEdmServiceDisable();
    std::vector<std::string> filePaths {TEST_INSTALL_HAP_PATH};
    int32_t ret = virtualManagerProxy_->InstallVirtualApp(filePaths, TEST_INSTALL_ACCOUNT_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::ADMIN_INACTIVE);
    ASSERT_EQ(ret, 9200001);
}

/**
 * @tc.name: DisallowedRunningAppsGetIpcFailTest
 * @tc.desc: Verify GetDisallowedRunningApps returns EXECUTE_TIME_OUT(9200016) and leaves apps
 *           empty when SendRequest fails on the GET path.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, DisallowedRunningAppsGetIpcFailTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(1)
        .WillOnce(Invoke(object_.GetRefPtr(), &EnterpriseDeviceMgrStubMock::InvokeSendRequestFail));
    std::vector<std::string> apps;
    int32_t ret = virtualManagerProxy_->GetDisallowedRunningApps(RUNNING_APPS_USER_ID,
        QueryPolicy::SELF, apps);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    ASSERT_EQ(ret, 9200016);
    ASSERT_TRUE(apps.empty());
}

/**
 * @tc.name: DisallowedRunningAppsSetBusinessErrorReplyTest
 * @tc.desc: Successful IPC preserves business errors and normalizes SYSTEM_ABNORMALLY to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, DisallowedRunningAppsSetBusinessErrorReplyTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(2)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(EdmReturnErrCode::SYSTEM_ABNORMALLY);
            return 0;
        }))
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
            return 0;
        }));
    MessageParcel setData;
    EXPECT_EQ(virtualManagerProxy_->AddOrRemoveDisallowedRunningApps(setData, FuncOperateType::SET),
        EdmReturnErrCode::EXECUTE_TIME_OUT);
    MessageParcel removeData;
    EXPECT_EQ(virtualManagerProxy_->AddOrRemoveDisallowedRunningApps(removeData, FuncOperateType::REMOVE),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: DisallowedRunningAppsGetBusinessErrorReplyTest
 * @tc.desc: Successful IPC returns reply business errors without parsing a string vector.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyTest, DisallowedRunningAppsGetBusinessErrorReplyTest, TestSize.Level1)
{
    EXPECT_CALL(*object_, SendRequest(_, _, _, _))
        .Times(2)
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(EdmReturnErrCode::SYSTEM_ABNORMALLY);
            return 0;
        }))
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
            return 0;
        }));
    std::vector<std::string> apps;
    EXPECT_EQ(virtualManagerProxy_->GetDisallowedRunningApps(RUNNING_APPS_USER_ID, QueryPolicy::SELF, apps),
        EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_TRUE(apps.empty());
    EXPECT_EQ(virtualManagerProxy_->GetDisallowedRunningApps(RUNNING_APPS_USER_ID, QueryPolicy::ALL, apps),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_TRUE(apps.empty());
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
