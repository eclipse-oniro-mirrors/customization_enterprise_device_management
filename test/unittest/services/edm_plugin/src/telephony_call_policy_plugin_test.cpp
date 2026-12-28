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
#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include "ashmem.h"
#include "iplugin_manager.h"

#define private public
#define protected public
#include "telephony_call_policy_plugin.h"
#undef private
#undef protected

#include "core_service_client.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "parameters.h"
#include "plugin_singleton.h"
#include "policy_flag.h"
#include "system_ability_definition.h"
#include "utils.h"
   
using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {

const std::string TEST_ADMIN_NAME = "testAdminName";
const std::string PARAM_DISALLOWED_TELEPHONY_CALL = "persist.edm.telephony_call_disable";
const std::string PARAM_CALL_POLICY_NUMBERS_ENABLE = "persist.edm.telephony_call_policy_numbers_enable";

class TelephonyCallPolicyPluginTest : public testing::Test {
   protected:
        static void SetUpTestSuite(void);

        static void TearDownTestSuite(void);
};

class MockPolicyManager : public IPolicyManager {
public:
    MOCK_METHOD4(GetPolicy, ErrCode(const std::string &, const std::string &, std::string &, int32_t));
};

namespace {
bool BuildCallAshmemPolicyData(MessageParcel &data, const std::string &callType, int32_t flag,
    const std::vector<std::string> &numbers)
{
    data.WriteString(callType);
    data.WriteInt32(flag);
    MessageParcel tempParcel;
    (void)tempParcel.SetMaxCapacity(EdmConstants::MAX_PARCEL_CAPACITY_OF_ASHMEM);
    if (!tempParcel.WriteStringVector(numbers)) {
        return false;
    }
    size_t dataSize = tempParcel.GetDataSize();
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("TestCallPolicyNumberList", dataSize);
    if (ashmem == nullptr || !ashmem->MapReadAndWriteAshmem()) {
        return false;
    }
    int32_t offset = 0;
    if (!ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(tempParcel.GetData()), dataSize, offset)) {
        return false;
    }
    data.WriteInt32(static_cast<int32_t>(dataSize));
    return data.WriteAshmem(ashmem);
}
} // namespace

void TelephonyCallPolicyPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void TelephonyCallPolicyPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestAddCallPolicyNumbersSuccess
 * @tc.desc: Test TelephonyCallPolicyPlugin::OnHandlePolicy function sucess.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestAddCallPolicyNumbersSuccess, TestSize.Level1)
{
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    std::string policyData;
    int32_t userId100 = 100;
    ret = plugin->GetOthersMergePolicyData(TEST_ADMIN_NAME, userId100, policyData);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestRemoveCallPolicyNumbersSuccess
 * @tc.desc: Test TelephonyCallPolicyPlugin::OnHandlePolicy function sucess.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestRemoveCallPolicyNumbersSuccess, TestSize.Level1)
{
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming", 0, numbers));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetCallPolicyNumbersSuccess
 * @tc.desc: Test TelephonyCallPolicyPlugin::GetCallPolicyNumbers function sucess.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestGetCallPolicyNumbersSuccess, TestSize.Level1)
{
    MessageParcel data;
    data.WriteString("incoming");
    data.WriteInt32(1);
    MessageParcel reply;
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::string policyData{""};
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}

/**
 * @tc.name: TestAddCallPolicyTrustBlockConflict
 * @tc.desc: Adding BLOCK_LIST while TRUST_LIST already exists for the same call type returns conflict.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestAddCallPolicyTrustBlockConflict, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string mergedPolicy = R"({"incoming":{"policyFlag":1,"numberList":["11111111"]}})";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(mergedPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("22222222");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming",
        static_cast<int32_t>(PolicyFlag::BLOCK_LIST), numbers));

    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestAddCallPolicyNumbersEnableParam
 * @tc.desc: Adding call policy numbers sets the enable persist param to true.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestAddCallPolicyNumbersEnableParam, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    system::SetParameter(PARAM_CALL_POLICY_NUMBERS_ENABLE, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming",
        static_cast<int32_t>(PolicyFlag::BLOCK_LIST), numbers));

    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(system::GetBoolParameter(PARAM_CALL_POLICY_NUMBERS_ENABLE, false));
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestRemoveCallPolicyNumbersDisableParam
 * @tc.desc: Removing the last call policy numbers sets the enable persist param to false.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestRemoveCallPolicyNumbersDisableParam, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    system::SetParameter(PARAM_CALL_POLICY_NUMBERS_ENABLE, "true");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming",
        static_cast<int32_t>(PolicyFlag::BLOCK_LIST), numbers));

    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_FALSE(system::GetBoolParameter(PARAM_CALL_POLICY_NUMBERS_ENABLE, true));
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnHandlePolicyDisallowedCall
 * @tc.desc: Test OnHandlePolicy when telephony call is disallowed.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestOnHandlePolicyDisallowedCall, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "true");
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::ENTERPRISE_POLICES_DENIED);
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
}

/**
 * @tc.name: TestOnHandlePolicyInvalidAshmemDataSize
 * @tc.desc: Test OnHandlePolicy with invalid ashmem data size (<=0).
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestOnHandlePolicyInvalidAshmemDataSize, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("incoming");
    data.WriteInt32(0);
    data.WriteInt32(0);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestOnHandlePolicyAshmemTooLarge
 * @tc.desc: Test OnHandlePolicy with ashmem data size exceeding max.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestOnHandlePolicyAshmemTooLarge, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("incoming");
    data.WriteInt32(0);
    data.WriteInt32(static_cast<int32_t>(EdmConstants::MAX_PARCEL_CAPACITY_OF_ASHMEM) + 1);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestOnHandlePolicyNullAshmem
 * @tc.desc: Test OnHandlePolicy when ReadAshmem returns null.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestOnHandlePolicyNullAshmem, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("incoming");
    data.WriteInt32(0);
    data.WriteInt32(100);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestOnHandlePolicyInvalidOperateType
 * @tc.desc: Test OnHandlePolicy with invalid operate type (GET).
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestOnHandlePolicyInvalidOperateType, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestRemoveCallPolicyTypeNotFound
 * @tc.desc: Test removing a policy type that doesn't exist in current policies.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestRemoveCallPolicyTypeNotFound, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "outgoing", 0, numbers));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestRemoveCallPolicyFlagMismatch
 * @tc.desc: Test removing a policy with mismatched flag.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestRemoveCallPolicyFlagMismatch, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming",
        static_cast<int32_t>(PolicyFlag::TRUST_LIST), numbers));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnAdminRemove
 * @tc.desc: Test OnAdminRemove with valid merge data.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestOnAdminRemove, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::string mergeData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    ErrCode ret = plugin->OnAdminRemove(TEST_ADMIN_NAME, "", mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnAdminRemoveDeserializeFail
 * @tc.desc: Test OnAdminRemove with invalid merge data (deserialize fails).
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestOnAdminRemoveDeserializeFail, TestSize.Level1)
{
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::string invalidMergeData = "invalid_json";
    ErrCode ret = plugin->OnAdminRemove(TEST_ADMIN_NAME, "", invalidMergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::SYSTEM_ABNORMALLY);
}

/**
 * @tc.name: TestOnOtherServiceStart
 * @tc.desc: Test OnOtherServiceStart with no existing policy.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestOnOtherServiceStart, TestSize.Level1)
{
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    plugin->OnOtherServiceStart(TELEPHONY_CALL_MANAGER_SYS_ABILITY_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnOtherServiceStartWithPolicy
 * @tc.desc: Test OnOtherServiceStart with existing policy data.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestOnOtherServiceStartWithPolicy, TestSize.Level1)
{
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string policy = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .Times(AtLeast(1))
        .WillRepeatedly(DoAll(SetArgReferee<2>(policy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    plugin->OnOtherServiceStart(TELEPHONY_CALL_MANAGER_SYS_ABILITY_ID);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestNotifyCallPolicyWithOutgoingAndIncoming
 * @tc.desc: Test NotifyCallPolicyToCallManager with both outgoing and incoming policies.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestNotifyCallPolicyWithOutgoingAndIncoming, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "outgoing",
        static_cast<int32_t>(PolicyFlag::TRUST_LIST), numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestIsTrustBlockConflictNoConflict
 * @tc.desc: Test IsTrustBlockConflict returns false when same flag or empty list.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestIsTrustBlockConflictNoConflict, TestSize.Level1)
{
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::map<std::string, TelephonyCallPolicyType> mergePolicies;
    TelephonyCallPolicyType policyType;
    policyType.policyFlag = static_cast<int32_t>(PolicyFlag::BLOCK_LIST);
    policyType.numberList = {"11111111"};
    mergePolicies["incoming"] = policyType;
    bool result = plugin->IsTrustBlockConflict("incoming", static_cast<int32_t>(PolicyFlag::BLOCK_LIST), mergePolicies);
    ASSERT_FALSE(result);
    result = plugin->IsTrustBlockConflict("outgoing", static_cast<int32_t>(PolicyFlag::BLOCK_LIST), mergePolicies);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: TestAddCallPolicyNumbersExceedSingleLimit
 * @tc.desc: Adding call policy numbers with more than the single-call limit returns PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestAddCallPolicyNumbersExceedSingleLimit, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    for (uint32_t i = 0; i <= EdmConstants::CallPolicy::NUMBER_LIST_MAX_SIZE; i++) {
        numbers.push_back(std::to_string(i));
    }
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestRemoveCallPolicyNumbersExceedSingleLimit
 * @tc.desc: Removing call policy numbers with more than the single-call limit returns PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestRemoveCallPolicyNumbersExceedSingleLimit, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    for (uint32_t i = 0; i <= EdmConstants::CallPolicy::NUMBER_LIST_MAX_SIZE; i++) {
        numbers.push_back(std::to_string(i));
    }
    ASSERT_TRUE(BuildCallAshmemPolicyData(data, "incoming", 0, numbers));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_CALL_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestAddCallPolicyNumbersExceedTotalLimit
 * @tc.desc: Adding call policy numbers making the total list exceed the limit returns PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonyCallPolicyPluginTest, TestAddCallPolicyNumbersExceedTotalLimit, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_TELEPHONY_CALL, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonyCallPolicyPlugin> plugin = std::make_shared<TelephonyCallPolicyPlugin>();
    std::map<std::string, TelephonyCallPolicyType> policies;
    std::map<std::string, TelephonyCallPolicyType> mergePolicies;
    TelephonyCallPolicyType currentPolicy;
    currentPolicy.policyFlag = static_cast<int32_t>(PolicyFlag::BLOCK_LIST);
    for (uint32_t i = 0; i < EdmConstants::CallPolicy::NUMBER_LIST_TOTAL_MAX_SIZE - 100; i++) {
        currentPolicy.numberList.push_back(std::to_string(i));
    }
    policies["incoming"] = currentPolicy;

    std::vector<std::string> addList;
    for (uint32_t i = 0; i < 200; i++) {
        addList.push_back("add" + std::to_string(i));
    }
    ErrCode ret = plugin->AddCurrentAndMergePolicy(policies, mergePolicies, "incoming",
        static_cast<int32_t>(PolicyFlag::BLOCK_LIST), addList);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    IPolicyManager::policyManagerInstance_ = nullptr;
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS