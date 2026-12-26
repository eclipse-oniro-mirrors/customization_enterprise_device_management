/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "set_hotspot_password_plugin.h"

#include <gtest/gtest.h>

#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "iplugin_manager.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {

class SetHotspotPasswordPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);

    static void TearDownTestSuite(void);
};

void SetHotspotPasswordPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmServiceEnable();
    Utils::SetEdmInitialEnv();
}

void SetHotspotPasswordPluginTest::TearDownTestSuite(void)
{
    Utils::SetEdmServiceDisable();
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestOnHandlePolicy_001
 * @tc.desc: Test OnHandlePolicy function with empty password.
 * @tc.type: FUNC
 */
HWTEST_F(SetHotspotPasswordPluginTest, TestOnHandlePolicy_001, TestSize.Level1)
{
    SetHotspotPasswordPlugin plugin;
    MessageParcel data;
    data.WriteInt32(0);
    data.WriteCString("");
    MessageParcel reply;
    HandlePolicyData handlePolicyData{"TestString", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_HOTSPOT_PASSWORD);
    ErrCode ret = plugin.OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID);
}

/**
 * @tc.name: TestOnHandlePolicy_002
 * @tc.desc: Test OnHandlePolicy function with password shorter than 8 bytes.
 * @tc.type: FUNC
 */
HWTEST_F(SetHotspotPasswordPluginTest, TestOnHandlePolicy_002, TestSize.Level1)
{
    SetHotspotPasswordPlugin plugin;
    MessageParcel data;
    data.WriteInt32(7);
    data.WriteCString("1234567");
    MessageParcel reply;
    HandlePolicyData handlePolicyData{"TestString", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_HOTSPOT_PASSWORD);
    ErrCode ret = plugin.OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID);
}

/**
 * @tc.name: TestOnHandlePolicy_003
 * @tc.desc: Test OnHandlePolicy function with password longer than 63 bytes.
 * @tc.type: FUNC
 */
HWTEST_F(SetHotspotPasswordPluginTest, TestOnHandlePolicy_003, TestSize.Level1)
{
    SetHotspotPasswordPlugin plugin;
    MessageParcel data;
    std::string password(64, 'a');
    data.WriteInt32(static_cast<int32_t>(password.size()));
    data.WriteCString(password.c_str());
    MessageParcel reply;
    HandlePolicyData handlePolicyData{"TestString", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_HOTSPOT_PASSWORD);
    ErrCode ret = plugin.OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID);
}

/**
 * @tc.name: TestOnHandlePolicy_004
 * @tc.desc: Test OnHandlePolicy function with valid password when hotspot is active.
 * @tc.type: FUNC
 */
HWTEST_F(SetHotspotPasswordPluginTest, TestOnHandlePolicy_004, TestSize.Level1)
{
    SetHotspotPasswordPlugin plugin;
    MessageParcel data;
    data.WriteInt32(8);
    data.WriteCString("12345678");
    MessageParcel reply;
    HandlePolicyData handlePolicyData{"TestString", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_HOTSPOT_PASSWORD);
    ErrCode ret = plugin.OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestOnHandlePolicy_005
 * @tc.desc: Test OnHandlePolicy function with password containing non-ASCII character.
 * @tc.type: FUNC
 */
HWTEST_F(SetHotspotPasswordPluginTest, TestOnHandlePolicy_005, TestSize.Level1)
{
    SetHotspotPasswordPlugin plugin;
    MessageParcel data;
    std::string password = "12345678中文";
    data.WriteInt32(static_cast<int32_t>(password.size()));
    data.WriteCString(password.c_str());
    MessageParcel reply;
    HandlePolicyData handlePolicyData{"TestString", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_HOTSPOT_PASSWORD);
    ErrCode ret = plugin.OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS