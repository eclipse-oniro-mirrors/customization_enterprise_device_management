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
#include <string>
#include <system_ability_definition.h>
#include <vector>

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
} // namespace TEST
} // namespace EDM
} // namespace OHOS
