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

#include "pad_mode_plugin.h"
#include "edm_ipc_interface_code.h"
#include "parameters.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
class PadModePluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);

    static void TearDownTestSuite(void);
};

void PadModePluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void PadModePluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestOnSetPolicyDisable
 * @tc.desc: Test disabling PAD mode: policy stored and persist.edm.pad_mode_disable
 *           written as true (persisted across reboot).
 * @tc.type: FUNC
 */
HWTEST_F(PadModePluginTest, TestOnSetPolicyDisable, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteBool(true);
    std::shared_ptr<IPlugin> plugin = std::make_shared<PadModePlugin>();
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::PAD_MODE);
    HandlePolicyData handlePolicyData{"false", "", false};
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);

    ASSERT_EQ(ret, ERR_OK);
    EXPECT_EQ(handlePolicyData.policyData, "true");
    EXPECT_TRUE(handlePolicyData.isChanged);
    EXPECT_EQ(system::GetParameter("persist.edm.pad_mode_disable", ""), "true");
}

/**
 * @tc.name: TestOnSetPolicyEnable
 * @tc.desc: Test cancelling PAD mode disable: policy cleared and
 *           persist.edm.pad_mode_disable set to false.
 * @tc.type: FUNC
 */
HWTEST_F(PadModePluginTest, TestOnSetPolicyEnable, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteBool(false);
    std::shared_ptr<IPlugin> plugin = std::make_shared<PadModePlugin>();
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::PAD_MODE);
    HandlePolicyData handlePolicyData{"true", "", false};
    ErrCode ret = plugin->OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);

    ASSERT_EQ(ret, ERR_OK);
    EXPECT_TRUE(handlePolicyData.policyData.empty());
    EXPECT_EQ(system::GetParameter("persist.edm.pad_mode_disable", ""), "false");
}

/**
 * @tc.name: TestOnAdminRemove
 * @tc.desc: Test OnAdminRemove clears the policy and the persist param without error.
 * @tc.type: FUNC
 */
class TestablePadModePlugin : public PadModePlugin {
public:
    using PadModePlugin::OnAdminRemove;
};

HWTEST_F(PadModePluginTest, TestOnAdminRemove, TestSize.Level1)
{
    TestablePadModePlugin plugin;
    std::string adminName{"testAdminName"};
    bool policyData = true;
    bool mergeData = false;
    ErrCode ret = plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);

    ASSERT_EQ(ret, ERR_OK);
    EXPECT_EQ(system::GetParameter("persist.edm.pad_mode_disable", ""), "false");
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
