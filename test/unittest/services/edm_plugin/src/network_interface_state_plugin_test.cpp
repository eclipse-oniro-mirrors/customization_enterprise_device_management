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

#include "network_interface_state_plugin.h"

#include "network_interface_state_plugin_test.h"

#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "errors.h"
#include "utils.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
constexpr int32_t INTERFACE_STATE_UP = 0;
constexpr int32_t INTERFACE_STATE_DOWN = 1;
constexpr int32_t INVALID_INTERFACE_STATE = 2;
constexpr int32_t DOWNSTREAM_FAILED = -1;
const char* const TEST_INTERFACE_NAME = "eth0";
} // namespace

void NetworkInterfaceStatePluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void NetworkInterfaceStatePluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
}

class NetworkInterfaceStatePluginMock : public NetworkInterfaceStatePlugin {
public:
    int32_t callCount_ = 0;
    std::string lastInterfaceName_;
    int32_t lastState_ = -1;
    int32_t setRet_ = ERR_OK;
    int32_t getRet_ = ERR_OK;
    int32_t linkState_ = INTERFACE_STATE_UP;

    std::uint32_t GetPolicyCode() const
    {
        return policyCode_;
    }

    const std::string &GetPolicyName() const
    {
        return policyName_;
    }

    const IPlugin::PolicyPermissionConfig &GetPermissionConfig() const
    {
        return permissionConfig_;
    }

    bool GetNeedSave() const
    {
        return needSave_;
    }

protected:
    int32_t SetInterfaceState(const std::string &ifaceName, NetworkInterfaceState state) override
    {
        callCount_++;
        lastInterfaceName_ = ifaceName;
        lastState_ = static_cast<int32_t>(state);
        if (getRet_ != ERR_OK) {
            return getRet_;
        }
        if (setRet_ != ERR_OK) {
            return EdmReturnErrCode::EXECUTE_TIME_OUT;
        }
        return ERR_OK;
    }

    int32_t GetInterfaceState(const std::string &ifaceName, NetworkInterfaceState &state) override
    {
        callCount_++;
        lastInterfaceName_ = ifaceName;
        state = static_cast<NetworkInterfaceState>(linkState_);
        return getRet_;
    }
};

/**
 * @tc.name: TestConstructor
 * @tc.desc: Verify constructor sets policyCode, policyName, permissionConfig and needSave correctly.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestConstructor, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    EXPECT_EQ(plugin.GetPolicyCode(), EdmInterfaceCode::NETWORK_INTERFACE_STATE);
    EXPECT_STREQ(plugin.GetPolicyName().c_str(), PolicyName::POLICY_NETWORK_INTERFACE_STATE);
    ASSERT_EQ(plugin.GetPermissionConfig().typePermissions.size(), 1u);
    EXPECT_EQ(plugin.GetPermissionConfig().typePermissions.at(IPlugin::PermissionType::SUPER_DEVICE_ADMIN),
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_NETWORK);
    EXPECT_EQ(plugin.GetPermissionConfig().apiType, IPlugin::ApiType::PUBLIC);
    EXPECT_FALSE(plugin.GetNeedSave());
}

/**
 * @tc.name: TestOnHandlePolicy_EmptyInterfaceName
 * @tc.desc: Empty interface name is refused before probing the downstream, no call happens.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnHandlePolicy_EmptyInterfaceName, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    MessageParcel data;
    data.WriteString("");
    data.WriteInt32(INTERFACE_STATE_DOWN);
    MessageParcel reply;
    HandlePolicyData policyData{"", "", false};

    ErrCode ret = plugin.OnHandlePolicy(0, data, reply, policyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(plugin.callCount_, 0);
}

/**
 * @tc.name: TestOnHandlePolicy_InvalidInterfaceState
 * @tc.desc: A state other than UP(0)/DOWN(1) is refused, so downstream is never called.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnHandlePolicy_InvalidInterfaceState, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    MessageParcel data;
    data.WriteString(TEST_INTERFACE_NAME);
    data.WriteInt32(INVALID_INTERFACE_STATE);
    MessageParcel reply;
    HandlePolicyData policyData{"", "", false};

    ErrCode ret = plugin.OnHandlePolicy(0, data, reply, policyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(plugin.callCount_, 0);
}

/**
 * @tc.name: TestOnHandlePolicy_SetDownSuccess
 * @tc.desc: DOWN request reaches downstream with the same interface name and state.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnHandlePolicy_SetDownSuccess, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    plugin.setRet_ = ERR_OK;
    MessageParcel data;
    data.WriteString(TEST_INTERFACE_NAME);
    data.WriteInt32(INTERFACE_STATE_DOWN);
    MessageParcel reply;
    HandlePolicyData policyData{"", "", false};

    ErrCode ret = plugin.OnHandlePolicy(0, data, reply, policyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(plugin.callCount_, 1);
    EXPECT_EQ(plugin.lastInterfaceName_, TEST_INTERFACE_NAME);
    EXPECT_EQ(plugin.lastState_, INTERFACE_STATE_DOWN);
}

/**
 * @tc.name: TestOnHandlePolicy_SetUpSuccess
 * @tc.desc: UP request reaches downstream with state UP.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnHandlePolicy_SetUpSuccess, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    plugin.setRet_ = ERR_OK;
    MessageParcel data;
    data.WriteString(TEST_INTERFACE_NAME);
    data.WriteInt32(INTERFACE_STATE_UP);
    MessageParcel reply;
    HandlePolicyData policyData{"", "", false};

    ErrCode ret = plugin.OnHandlePolicy(0, data, reply, policyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(plugin.callCount_, 1);
    EXPECT_EQ(plugin.lastState_, INTERFACE_STATE_UP);
}

/**
 * @tc.name: TestOnHandlePolicy_DownstreamFail
 * @tc.desc: Downstream failure is mapped to EXECUTE_TIME_OUT while still calling downstream once.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnHandlePolicy_DownstreamFail, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    plugin.setRet_ = DOWNSTREAM_FAILED;
    MessageParcel data;
    data.WriteString(TEST_INTERFACE_NAME);
    data.WriteInt32(INTERFACE_STATE_DOWN);
    MessageParcel reply;
    HandlePolicyData policyData{"", "", false};

    ErrCode ret = plugin.OnHandlePolicy(0, data, reply, policyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_EQ(plugin.callCount_, 1);
}

/**
 * @tc.name: TestOnHandlePolicy_PreCheckFail
 * @tc.desc: Interface pre-check failure is passed through without mapping to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnHandlePolicy_PreCheckFail, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    plugin.getRet_ = EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    MessageParcel data;
    data.WriteString(TEST_INTERFACE_NAME);
    data.WriteInt32(INTERFACE_STATE_DOWN);
    MessageParcel reply;
    HandlePolicyData policyData{"", "", false};

    ErrCode ret = plugin.OnHandlePolicy(0, data, reply, policyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(plugin.callCount_, 1);
}

/**
 * @tc.name: TestOnHandlePolicy_InterfaceNotFound
 * @tc.desc: A missing interface is reported as NETWORK_INTERFACE_NOT_EXIST without mapping to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnHandlePolicy_InterfaceNotFound, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    plugin.getRet_ = EdmReturnErrCode::NETWORK_INTERFACE_NOT_EXIST;
    MessageParcel data;
    data.WriteString(TEST_INTERFACE_NAME);
    data.WriteInt32(INTERFACE_STATE_DOWN);
    MessageParcel reply;
    HandlePolicyData policyData{"", "", false};

    ErrCode ret = plugin.OnHandlePolicy(0, data, reply, policyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::NETWORK_INTERFACE_NOT_EXIST);
    EXPECT_EQ(plugin.callCount_, 1);
}

/**
 * @tc.name: TestOnGetPolicy_EmptyInterfaceName
 * @tc.desc: Empty interface name is refused and the error code is written into the reply.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnGetPolicy_EmptyInterfaceName, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    MessageParcel data;
    data.WriteString("");
    MessageParcel reply;
    std::string policyData;

    ErrCode ret = plugin.OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    int32_t replyRet = 0;
    ASSERT_TRUE(reply.ReadInt32(replyRet));
    EXPECT_EQ(replyRet, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(plugin.callCount_, 0);
}

/**
 * @tc.name: TestOnGetPolicy_InterfaceUp
 * @tc.desc: Link up is reported as UP(0) in the reply after the success code.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnGetPolicy_InterfaceUp, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    plugin.getRet_ = ERR_OK;
    plugin.linkState_ = INTERFACE_STATE_UP;
    MessageParcel data;
    data.WriteString(TEST_INTERFACE_NAME);
    MessageParcel reply;
    std::string policyData;

    ErrCode ret = plugin.OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    int32_t replyRet = 0;
    int32_t state = -1;
    ASSERT_TRUE(reply.ReadInt32(replyRet));
    ASSERT_TRUE(reply.ReadInt32(state));
    EXPECT_EQ(replyRet, ERR_OK);
    EXPECT_EQ(state, INTERFACE_STATE_UP);
    EXPECT_EQ(plugin.lastInterfaceName_, TEST_INTERFACE_NAME);
}

/**
 * @tc.name: TestOnGetPolicy_InterfaceDown
 * @tc.desc: Link down is reported as DOWN(1) in the reply.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnGetPolicy_InterfaceDown, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    plugin.getRet_ = ERR_OK;
    plugin.linkState_ = INTERFACE_STATE_DOWN;
    MessageParcel data;
    data.WriteString(TEST_INTERFACE_NAME);
    MessageParcel reply;
    std::string policyData;

    ErrCode ret = plugin.OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    int32_t replyRet = 0;
    int32_t state = -1;
    ASSERT_TRUE(reply.ReadInt32(replyRet));
    ASSERT_TRUE(reply.ReadInt32(state));
    EXPECT_EQ(replyRet, ERR_OK);
    EXPECT_EQ(state, INTERFACE_STATE_DOWN);
}

/**
 * @tc.name: TestOnGetPolicy_InterfaceNotFound
 * @tc.desc: A missing interface returns NETWORK_INTERFACE_NOT_EXIST and no state value.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnGetPolicy_InterfaceNotFound, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    plugin.getRet_ = EdmReturnErrCode::NETWORK_INTERFACE_NOT_EXIST;
    MessageParcel data;
    data.WriteString("not_exist0");
    MessageParcel reply;
    std::string policyData;

    ErrCode ret = plugin.OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::NETWORK_INTERFACE_NOT_EXIST);
    int32_t replyRet = 0;
    ASSERT_TRUE(reply.ReadInt32(replyRet));
    EXPECT_EQ(replyRet, EdmReturnErrCode::NETWORK_INTERFACE_NOT_EXIST);
}

/**
 * @tc.name: TestOnGetPolicy_DownstreamTimeout
 * @tc.desc: A downstream failure returns EXECUTE_TIME_OUT without writing a state value.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceStatePluginTest, TestOnGetPolicy_DownstreamTimeout, TestSize.Level1)
{
    NetworkInterfaceStatePluginMock plugin;
    plugin.getRet_ = EdmReturnErrCode::EXECUTE_TIME_OUT;
    MessageParcel data;
    data.WriteString(TEST_INTERFACE_NAME);
    MessageParcel reply;
    std::string policyData;

    ErrCode ret = plugin.OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    int32_t replyRet = 0;
    ASSERT_TRUE(reply.ReadInt32(replyRet));
    EXPECT_EQ(replyRet, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
