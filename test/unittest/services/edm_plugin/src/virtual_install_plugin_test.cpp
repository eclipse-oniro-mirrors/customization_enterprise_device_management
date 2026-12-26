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
#include <message_parcel.h>

#include <string>

#define private public
#define protected public
#include "virtual_install_plugin.h"
#undef protected
#undef private

#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "handle_policy_data.h"
#include "iplugin.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
class VirtualInstallPluginTest : public testing::Test {};

/**
 * @tc.name: TestOnHandlePolicySetReturnsExecuteTimeout
 * @tc.desc: Basic implementation returns EXECUTE_TIME_OUT(9200016) for SET when no extension
 *           plugin has taken over (AC-5.1).
 * @tc.type: FUNC
 */
HWTEST_F(VirtualInstallPluginTest, TestOnHandlePolicySetReturnsExecuteTimeout, TestSize.Level1)
{
    VirtualInstallPlugin plugin;
    MessageParcel data;
    MessageParcel reply;
    HandlePolicyData policyData;
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::VIRTUAL_INSTALL);
    ErrCode ret = plugin.OnHandlePolicy(funcCode, data, reply, policyData, EdmConstants::DEFAULT_USER_ID);
    ASSERT_EQ(ret, static_cast<ErrCode>(EdmReturnErrCode::EXECUTE_TIME_OUT));
}

/**
 * @tc.name: TestOnHandlePolicyUnsupportedOperateType
 * @tc.desc: Non-SET operate type is rejected with EXECUTE_TIME_OUT(9200016), the same defensive
 *           errcode as the not-taken-over path (no separate parameter errcode is exposed).
 * @tc.type: FUNC
 */
HWTEST_F(VirtualInstallPluginTest, TestOnHandlePolicyUnsupportedOperateType, TestSize.Level1)
{
    VirtualInstallPlugin plugin;
    MessageParcel data;
    MessageParcel reply;
    HandlePolicyData policyData;
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE),
        EdmInterfaceCode::VIRTUAL_INSTALL);
    ErrCode ret = plugin.OnHandlePolicy(funcCode, data, reply, policyData, EdmConstants::DEFAULT_USER_ID);
    ASSERT_EQ(ret, static_cast<ErrCode>(EdmReturnErrCode::EXECUTE_TIME_OUT));
}

/**
 * @tc.name: TestOnGetPolicyNotSupported
 * @tc.desc: OnGetPolicy writes and returns EXECUTE_TIME_OUT (no query interface is provided).
 * @tc.type: FUNC
 */
HWTEST_F(VirtualInstallPluginTest, TestOnGetPolicyNotSupported, TestSize.Level1)
{
    VirtualInstallPlugin plugin;
    std::string value;
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = plugin.OnGetPolicy(value, data, reply, EdmConstants::DEFAULT_USER_ID);
    ASSERT_EQ(ret, static_cast<ErrCode>(EdmReturnErrCode::EXECUTE_TIME_OUT));
    reply.RewindRead(0);
    int32_t replied = 0;
    ASSERT_TRUE(reply.ReadInt32(replied));
    ASSERT_EQ(replied, static_cast<int32_t>(EdmReturnErrCode::EXECUTE_TIME_OUT));
}

/**
 * @tc.name: TestPluginAttributes
 * @tc.desc: Plugin code/policy name/permission config follow the confirmed constants:
 *           1251, "virtual_install", ENTERPRISE_MANAGE_VIRTUAL for SUPER_DEVICE_ADMIN only,
 *           PUBLIC api type and needSave=false.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualInstallPluginTest, TestPluginAttributes, TestSize.Level1)
{
    VirtualInstallPlugin plugin;
    ASSERT_EQ(plugin.GetCode(), EdmInterfaceCode::VIRTUAL_INSTALL);
    ASSERT_EQ(plugin.GetCode(), 1251U);
    ASSERT_TRUE(plugin.GetPolicyName() == PolicyName::POLICY_VIRTUAL_INSTALL);
    ASSERT_TRUE(plugin.GetPolicyName() == "virtual_install");
    ASSERT_FALSE(plugin.needSave_);
    ASSERT_EQ(plugin.permissionConfig_.apiType, IPlugin::ApiType::PUBLIC);
    auto it = plugin.permissionConfig_.typePermissions.find(IPlugin::PermissionType::SUPER_DEVICE_ADMIN);
    ASSERT_TRUE(it != plugin.permissionConfig_.typePermissions.end());
    ASSERT_TRUE(it->second == EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL);
    ASSERT_TRUE(plugin.permissionConfig_.typePermissions.find(
        IPlugin::PermissionType::NORMAL_DEVICE_ADMIN) == plugin.permissionConfig_.typePermissions.end());
}

/**
 * @tc.name: TestRepeatedCallsConsistent
 * @tc.desc: Stateless guard: repeated calls keep the same observable behavior and leave no
 *           residue (needSave=false, BR-1).
 * @tc.type: FUNC
 */
HWTEST_F(VirtualInstallPluginTest, TestRepeatedCallsConsistent, TestSize.Level1)
{
    VirtualInstallPlugin plugin;
    for (int32_t i = 0; i < 2; i++) {
        MessageParcel data;
        MessageParcel reply;
        HandlePolicyData policyData;
        std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
            EdmInterfaceCode::VIRTUAL_INSTALL);
        ErrCode ret = plugin.OnHandlePolicy(funcCode, data, reply, policyData, EdmConstants::DEFAULT_USER_ID);
        ASSERT_EQ(ret, static_cast<ErrCode>(EdmReturnErrCode::EXECUTE_TIME_OUT));
    }
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
