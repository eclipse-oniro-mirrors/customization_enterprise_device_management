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

#include <vector>

#include "display_manager.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "extended_screen_display_mode_plugin.h"
#include "func_code.h"
#include "iplugin_manager.h"
#include "screen.h"
#include "screen_manager.h"
#include "system_ability_definition.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {

namespace {
constexpr int32_t EXTEND_POLICY_MIRROR = 0;
constexpr int32_t EXTEND_POLICY_EXTEND = 1;
constexpr int32_t INVALID_EXTEND_POLICY = 2;
constexpr std::uint64_t ALL_SCREENS_ID = 0;
constexpr std::uint64_t NONEXISTENT_SCREEN_ID = 999999;
constexpr size_t MIN_MULTI_SCREEN_COUNT = 2;

// The plugin delegates to the real display manager, so the outcome for screenId 0 depends
// on the physical screen count of the test environment. Derive the expected code from it
// instead of assuming a single-screen environment.
ErrCode ExpectedCodeForAllScreens()
{
    std::vector<sptr<Rosen::Screen>> screens;
    auto ret = Rosen::ScreenManager::GetInstance().GetAllScreens(screens);
    if (ret != Rosen::DMError::DM_OK || screens.size() < MIN_MULTI_SCREEN_COUNT) {
        return EdmReturnErrCode::MAIN_SCREEN_EXTEND_POLICY_NOT_ALLOWED;
    }
    return ERR_OK;
}
}

class ExtendedScreenDisplayModePluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);
    static void TearDownTestSuite(void);
};

void ExtendedScreenDisplayModePluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmServiceEnable();
    Utils::SetEdmInitialEnv();
}

void ExtendedScreenDisplayModePluginTest::TearDownTestSuite(void)
{
    Utils::SetEdmServiceDisable();
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: Constructor_InitAttributes_Success
 * @tc.desc: Test plugin constructor sets policy code, name, permission and does not persist.
 * @tc.type: FUNC
 */
HWTEST_F(ExtendedScreenDisplayModePluginTest, Constructor_InitAttributes_Success, TestSize.Level1)
{
    ExtendedScreenDisplayModePlugin plugin;
    EXPECT_EQ(plugin.GetCode(), EdmInterfaceCode::EXTENDED_SCREEN_DISPLAY_MODE);
    EXPECT_EQ(plugin.GetPolicyName(), PolicyName::POLICY_EXTENDED_SCREEN_DISPLAY_MODE);
    EXPECT_FALSE(plugin.NeedSavePolicy());
    std::string permission = plugin.GetPermission(
        FuncOperateType::SET, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
    EXPECT_EQ(permission, EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SETTINGS);
}

/**
 * @tc.name: OnHandlePolicy_AllScreensMirror_NoExtendedScreen
 * @tc.desc: Test screenId 0 mirror policy returns 9201086 without extended screens, ERR_OK with them.
 * @tc.type: FUNC
 */
HWTEST_F(ExtendedScreenDisplayModePluginTest, OnHandlePolicy_AllScreensMirror_NoExtendedScreen, TestSize.Level1)
{
    ExtendedScreenDisplayModePlugin plugin;
    MessageParcel data;
    data.WriteUint64(ALL_SCREENS_ID);
    data.WriteInt32(EXTEND_POLICY_MIRROR);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    ErrCode code = plugin.OnHandlePolicy(0, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(code, ExpectedCodeForAllScreens());
    EXPECT_FALSE(handlePolicyData.isChanged);
    EXPECT_TRUE(handlePolicyData.policyData.empty());
    EXPECT_TRUE(handlePolicyData.mergePolicyData.empty());
}

/**
 * @tc.name: OnHandlePolicy_AllScreensExtend_NoExtendedScreen
 * @tc.desc: Test screenId 0 extend policy returns 9201086 without extended screens, ERR_OK with them.
 * @tc.type: FUNC
 */
HWTEST_F(ExtendedScreenDisplayModePluginTest, OnHandlePolicy_AllScreensExtend_NoExtendedScreen, TestSize.Level1)
{
    ExtendedScreenDisplayModePlugin plugin;
    MessageParcel data;
    data.WriteUint64(ALL_SCREENS_ID);
    data.WriteInt32(EXTEND_POLICY_EXTEND);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    ErrCode code = plugin.OnHandlePolicy(0, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(code, ExpectedCodeForAllScreens());
    EXPECT_FALSE(handlePolicyData.isChanged);
    EXPECT_TRUE(handlePolicyData.policyData.empty());
    EXPECT_TRUE(handlePolicyData.mergePolicyData.empty());
}

/**
 * @tc.name: OnHandlePolicy_SpecificScreenMirror_ScreenNotExist
 * @tc.desc: Test a nonexistent screen returns 9201087 for mirror policy.
 * @tc.type: FUNC
 */
HWTEST_F(ExtendedScreenDisplayModePluginTest, OnHandlePolicy_SpecificScreenMirror_ScreenNotExist, TestSize.Level1)
{
    ExtendedScreenDisplayModePlugin plugin;
    MessageParcel data;
    data.WriteUint64(NONEXISTENT_SCREEN_ID);
    data.WriteInt32(EXTEND_POLICY_MIRROR);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    ErrCode code = plugin.OnHandlePolicy(0, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(code, EdmReturnErrCode::SCREEN_NOT_EXIST);
    EXPECT_FALSE(handlePolicyData.isChanged);
    EXPECT_TRUE(handlePolicyData.policyData.empty());
    EXPECT_TRUE(handlePolicyData.mergePolicyData.empty());
}

/**
 * @tc.name: OnHandlePolicy_SpecificScreenExtend_ScreenNotExist
 * @tc.desc: Test a nonexistent screen returns 9201087 for extend policy.
 * @tc.type: FUNC
 */
HWTEST_F(ExtendedScreenDisplayModePluginTest, OnHandlePolicy_SpecificScreenExtend_ScreenNotExist, TestSize.Level1)
{
    ExtendedScreenDisplayModePlugin plugin;
    MessageParcel data;
    data.WriteUint64(NONEXISTENT_SCREEN_ID);
    data.WriteInt32(EXTEND_POLICY_EXTEND);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    ErrCode code = plugin.OnHandlePolicy(0, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(code, EdmReturnErrCode::SCREEN_NOT_EXIST);
    EXPECT_FALSE(handlePolicyData.isChanged);
    EXPECT_TRUE(handlePolicyData.policyData.empty());
    EXPECT_TRUE(handlePolicyData.mergePolicyData.empty());
}

/**
 * @tc.name: OnHandlePolicy_InvalidExtendPolicy_ParamError
 * @tc.desc: Test an extend policy other than 0 and 1 returns 9200012.
 * @tc.type: FUNC
 */
HWTEST_F(ExtendedScreenDisplayModePluginTest, OnHandlePolicy_InvalidExtendPolicy_ParamError, TestSize.Level1)
{
    ExtendedScreenDisplayModePlugin plugin;
    MessageParcel data;
    data.WriteUint64(ALL_SCREENS_ID);
    data.WriteInt32(INVALID_EXTEND_POLICY);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    ErrCode code = plugin.OnHandlePolicy(0, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(code, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_FALSE(handlePolicyData.isChanged);
    EXPECT_TRUE(handlePolicyData.policyData.empty());
    EXPECT_TRUE(handlePolicyData.mergePolicyData.empty());
}

/**
 * @tc.name: OnHandlePolicy_NegativeExtendPolicy_ParamError
 * @tc.desc: Test a negative extend policy returns 9200012.
 * @tc.type: FUNC
 */
HWTEST_F(ExtendedScreenDisplayModePluginTest, OnHandlePolicy_NegativeExtendPolicy_ParamError, TestSize.Level1)
{
    ExtendedScreenDisplayModePlugin plugin;
    MessageParcel data;
    data.WriteUint64(ALL_SCREENS_ID);
    data.WriteInt32(-1);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    ErrCode code = plugin.OnHandlePolicy(0, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(code, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_FALSE(handlePolicyData.isChanged);
    EXPECT_TRUE(handlePolicyData.policyData.empty());
}

/**
 * @tc.name: OnHandlePolicy_InvalidPolicySpecificScreen_ParamError
 * @tc.desc: Test extend policy validation also applies to a specific screen.
 * @tc.type: FUNC
 */
HWTEST_F(ExtendedScreenDisplayModePluginTest, OnHandlePolicy_InvalidPolicySpecificScreen_ParamError, TestSize.Level1)
{
    ExtendedScreenDisplayModePlugin plugin;
    MessageParcel data;
    data.WriteUint64(NONEXISTENT_SCREEN_ID);
    data.WriteInt32(INVALID_EXTEND_POLICY);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    ErrCode code = plugin.OnHandlePolicy(0, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(code, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_FALSE(handlePolicyData.isChanged);
    EXPECT_TRUE(handlePolicyData.policyData.empty());
    EXPECT_TRUE(handlePolicyData.mergePolicyData.empty());
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
