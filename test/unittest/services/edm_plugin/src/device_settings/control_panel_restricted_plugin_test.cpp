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

#define private public
#define protected public
#include "control_panel_restricted_plugin.h"
#undef protected
#undef private

#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "iextra_policy_notification.h"
#include "override_interface_name.h"
#include "parameters.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string PARAM_CONTROL_PANEL_RESTRICTED = "persist.edm.control_panel_restricted";

class ControlPanelMockExtraPolicyNotification : public IExtraPolicyNotification {
public:
    bool NotifyPolicyChanged(const std::string &interfaceName, const std::string &parameters) override
    {
        policyChangedCount_++;
        lastInterfaceName_ = interfaceName;
        return true;
    }

    bool NotifyControlPanelRestrictedChanged() override
    {
        count_++;
        return true;
    }

    int32_t count_ = 0;
    int32_t policyChangedCount_ = 0;
    std::string lastInterfaceName_;
};

class ScopedPolicyNotification {
public:
    explicit ScopedPolicyNotification(IExtraPolicyNotification *mock)
    {
        original_ = IExtraPolicyNotification::instance_;
        IExtraPolicyNotification::instance_ = mock;
    }

    ~ScopedPolicyNotification()
    {
        IExtraPolicyNotification::instance_ = original_;
    }

private:
    IExtraPolicyNotification *original_ = nullptr;
};

class ControlPanelRestrictedPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);
    static void TearDownTestSuite(void);
};

void ControlPanelRestrictedPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void ControlPanelRestrictedPluginTest::TearDownTestSuite(void)
{
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "false");
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: Constructor_Normal_Success
 * @tc.desc: Test constructor sets policy code, name and persist param correctly.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, Constructor_Normal_Success, TestSize.Level1)
{
    ControlPanelRestrictedPlugin plugin;
    EXPECT_EQ(plugin.policyCode_, EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
    EXPECT_EQ(plugin.policyName_, PolicyName::POLICY_CONTROL_PANEL_RESTRICTED);
    EXPECT_EQ(plugin.persistParam_, PARAM_CONTROL_PANEL_RESTRICTED);
    EXPECT_TRUE(plugin.NeedSavePolicy());
}

/**
 * @tc.name: OnSetPolicy_True_Success
 * @tc.desc: Test setting restricted mode to true writes persist param directly.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnSetPolicy_True_Success, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    HandlePolicyData handlePolicyData{"", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "false");

    data.WriteBool(true);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(handlePolicyData.isChanged);
    EXPECT_EQ(system::GetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "false"), "true");
}

/**
 * @tc.name: OnSetPolicy_False_Success
 * @tc.desc: Test setting restricted mode to false writes persist param directly.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnSetPolicy_False_Success, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    HandlePolicyData handlePolicyData{"true", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true");

    data.WriteBool(false);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(handlePolicyData.isChanged);
    EXPECT_EQ(system::GetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true"), "false");
}

/**
 * @tc.name: OnSetPolicy_SameValue_NoChange
 * @tc.desc: Test setting the same value does not report a global change.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnSetPolicy_SameValue_NoChange, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    HandlePolicyData handlePolicyData{"true", "true", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true");

    data.WriteBool(true);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(handlePolicyData.isChanged);
    EXPECT_EQ(system::GetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true"), "true");
}

/**
 * @tc.name: OnHandlePolicyDone_GlobalChanged_Notify
 * @tc.desc: Test a global flag change notifies both MDM subscribers and the control panel.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnHandlePolicyDone_GlobalChanged_Notify, TestSize.Level1)
{
    ControlPanelMockExtraPolicyNotification mock;
    ScopedPolicyNotification guard(&mock);
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);

    plugin->OnHandlePolicyDone(funcCode, "com.edm.test.admin", true, DEFAULT_USER_ID);
    EXPECT_EQ(mock.count_, 1);
    EXPECT_EQ(mock.policyChangedCount_, 1);
    EXPECT_EQ(mock.lastInterfaceName_, OverrideInterfaceName::DeviceSettings::SET_CONTROL_PANEL_RESTRICTED);
}

/**
 * @tc.name: OnHandlePolicyDone_GlobalUnchanged_StillNotifyControlPanel
 * @tc.desc: Test an unchanged global value still notifies the control panel but not MDM subscribers.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnHandlePolicyDone_GlobalUnchanged_StillNotifyControlPanel,
    TestSize.Level1)
{
    ControlPanelMockExtraPolicyNotification mock;
    ScopedPolicyNotification guard(&mock);
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);

    plugin->OnHandlePolicyDone(funcCode, "com.edm.test.admin", false, DEFAULT_USER_ID);
    EXPECT_EQ(mock.count_, 1);
    EXPECT_EQ(mock.policyChangedCount_, 0);
}

/**
 * @tc.name: OnAdminRemove_GlobalChanged_NotifyControlPanel
 * @tc.desc: Test removing the last true holder triggers the control panel broadcast.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnAdminRemove_GlobalChanged_NotifyControlPanel, TestSize.Level1)
{
    ControlPanelMockExtraPolicyNotification mock;
    ScopedPolicyNotification guard(&mock);
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true");

    ErrCode ret = plugin->OnAdminRemove("com.edm.test.admin", EdmConstants::CONST_TRUE, "", DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(mock.count_, 1);
    EXPECT_EQ(mock.policyChangedCount_, 1);
    EXPECT_EQ(mock.lastInterfaceName_, OverrideInterfaceName::DeviceSettings::SET_CONTROL_PANEL_RESTRICTED);
}

/**
 * @tc.name: OnSetPolicy_FalseWithOtherAdminTrue_KeepsRestricted
 * @tc.desc: Test false from one admin cannot disable another admin's restriction.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnSetPolicy_FalseWithOtherAdminTrue_KeepsRestricted, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    HandlePolicyData handlePolicyData{"", "true", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true");

    data.WriteBool(false);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(handlePolicyData.isChanged);
    EXPECT_EQ(handlePolicyData.policyData, "");
    EXPECT_EQ(handlePolicyData.mergePolicyData, EdmConstants::CONST_TRUE);
    EXPECT_EQ(system::GetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "false"), "true");
}

/**
 * @tc.name: OnSetPolicy_TrueWithoutOtherAdminTrue_EnablesRestricted
 * @tc.desc: Test true enables the device restriction when no other admin holds true.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnSetPolicy_TrueWithoutOtherAdminTrue_EnablesRestricted, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    HandlePolicyData handlePolicyData{"", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "false");

    data.WriteBool(true);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(handlePolicyData.isChanged);
    EXPECT_EQ(handlePolicyData.mergePolicyData, EdmConstants::CONST_TRUE);
    EXPECT_EQ(system::GetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "false"), "true");
}

/**
 * @tc.name: OnGetPolicy_DeviceLevelTrue_OtherAdminQuery_ReturnTrue
 * @tc.desc: Test an admin that never set the policy still gets the device-level persist value.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnGetPolicy_DeviceLevelTrue_OtherAdminQuery_ReturnTrue, TestSize.Level1)
{
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    std::string policyData = "";
    MessageParcel data;
    MessageParcel reply;
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true");

    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(reply.ReadInt32(), ERR_OK);
    EXPECT_TRUE(reply.ReadBool());
}

/**
 * @tc.name: OnGetPolicy_PersistFalse_ReturnFalse
 * @tc.desc: Test persist param is the source of truth even when policy data holds a stale true.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnGetPolicy_PersistFalse_ReturnFalse, TestSize.Level1)
{
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    std::string policyData = EdmConstants::CONST_TRUE;
    MessageParcel data;
    MessageParcel reply;
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "false");

    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(reply.ReadInt32(), ERR_OK);
    EXPECT_FALSE(reply.ReadBool());
}

/**
 * @tc.name: OnGetPolicy_InvalidPersistValue_ReturnError
 * @tc.desc: Test query returns execute error when the persist value is invalid.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnGetPolicy_InvalidPersistValue_ReturnError, TestSize.Level1)
{
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "invalid");

    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: OnAdminRemove_LastHolder_ClearPersist
 * @tc.desc: Test admin removal clears persist when no other configured admin holds true.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnAdminRemove_LastHolder_ClearPersist, TestSize.Level1)
{
    ControlPanelMockExtraPolicyNotification mock;
    ScopedPolicyNotification guard(&mock);
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true");

    ErrCode ret = plugin->OnAdminRemove("com.edm.test.admin", EdmConstants::CONST_TRUE, "", DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(mock.count_, 1);
    EXPECT_EQ(mock.policyChangedCount_, 1);
    EXPECT_EQ(system::GetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true"), "false");
}

/**
 * @tc.name: OnAdminRemove_OtherHolder_KeepPersist
 * @tc.desc: Test admin removal keeps persist when another configured admin holds true.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnAdminRemove_OtherHolder_KeepPersist, TestSize.Level1)
{
    ControlPanelMockExtraPolicyNotification mock;
    ScopedPolicyNotification guard(&mock);
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true");

    ErrCode ret = plugin->OnAdminRemove("com.edm.test.admin", EdmConstants::CONST_TRUE,
        EdmConstants::CONST_TRUE, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(mock.count_, 0);
    EXPECT_EQ(mock.policyChangedCount_, 0);
    EXPECT_EQ(system::GetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true"), "true");
}

/**
 * @tc.name: OnSetPolicy_CurrentAdminFalse_OtherAdminTrue_KeepsRestricted
 * @tc.desc: Test revoking one admin's true keeps the global restriction while another admin still holds true.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnSetPolicy_CurrentAdminFalse_OtherAdminTrue_KeepsRestricted,
    TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    HandlePolicyData handlePolicyData{"true", "true", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
    system::SetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "true");

    data.WriteBool(false);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(handlePolicyData.isChanged);
    EXPECT_EQ(handlePolicyData.policyData, "");
    EXPECT_EQ(handlePolicyData.mergePolicyData, EdmConstants::CONST_TRUE);
    EXPECT_EQ(system::GetParameter(PARAM_CONTROL_PANEL_RESTRICTED, "false"), "true");
}

/**
 * @tc.name: OnSetPolicy_InvalidPersistParam_ReturnsExecuteTimeout
 * @tc.desc: Test a persist write failure keeps the public API error code at 9200016.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnSetPolicy_InvalidPersistParam_ReturnsExecuteTimeout, TestSize.Level1)
{
    ControlPanelMockExtraPolicyNotification mock;
    ScopedPolicyNotification guard(&mock);
    MessageParcel data;
    MessageParcel reply;
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    plugin->persistParam_ = "persist.edm.invalid@param name";
    HandlePolicyData handlePolicyData{"", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);

    data.WriteBool(true);
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_EQ(mock.count_, 0);
    EXPECT_EQ(mock.policyChangedCount_, 0);
}

/**
 * @tc.name: OnAdminRemove_InvalidPersistParam_ReturnsExecuteTimeout
 * @tc.desc: Test a persist clear failure during admin removal returns 9200016.
 * @tc.type: FUNC
 */
HWTEST_F(ControlPanelRestrictedPluginTest, OnAdminRemove_InvalidPersistParam_ReturnsExecuteTimeout, TestSize.Level1)
{
    ControlPanelMockExtraPolicyNotification mock;
    ScopedPolicyNotification guard(&mock);
    auto plugin = std::make_shared<ControlPanelRestrictedPlugin>();
    plugin->persistParam_ = "persist.edm.invalid@param name";

    ErrCode ret = plugin->OnAdminRemove("com.edm.test.admin", EdmConstants::CONST_TRUE, "", DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_EQ(mock.count_, 0);
    EXPECT_EQ(mock.policyChangedCount_, 0);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS