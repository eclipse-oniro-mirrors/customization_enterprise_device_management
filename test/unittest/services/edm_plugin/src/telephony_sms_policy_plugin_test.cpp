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
#include <gmock/gmock.h>
#include "ashmem.h"
#include "iplugin_manager.h"

#define private public
#define protected public
#include "telephony_sms_policy_plugin.h"
#undef private
#undef protected

#include "core_service_client.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "parameters.h"
#include "plugin_singleton.h"
#include "policy_flag.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {

const std::string TEST_ADMIN_NAME = "testAdminName";
const std::string PARAM_DISALLOWED_SMS = "persist.edm.sms_disable";
const std::string PARAM_DISALLOWED_MMS = "persist.edm.mms_disable";

class TelephonySmsPolicyPluginTest : public testing::Test {
   protected:
        static void SetUpTestSuite(void);

        static void TearDownTestSuite(void);
};

class MockPolicyManager : public IPolicyManager {
public:
    MOCK_METHOD4(GetPolicy, ErrCode(const std::string &, const std::string &, std::string &, int32_t));
};

namespace {
bool BuildSmsAshmemPolicyData(MessageParcel &data, const std::string &smsType, int32_t flag,
    const std::vector<std::string> &numbers)
{
    data.WriteString(smsType);
    data.WriteInt32(flag);
    MessageParcel tempParcel;
    (void)tempParcel.SetMaxCapacity(EdmConstants::MAX_PARCEL_CAPACITY_OF_ASHMEM);
    if (!tempParcel.WriteStringVector(numbers)) {
        return false;
    }
    size_t dataSize = tempParcel.GetDataSize();
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("TestSmsPolicyNumberList", dataSize);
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

void TelephonySmsPolicyPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void TelephonySmsPolicyPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestAddSmsPolicyNumbersSuccess
 * @tc.desc: Test TelephonySmsPolicyPlugin::OnHandlePolicy function sucess.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestAddSmsPolicyNumbersSuccess, TestSize.Level1)
{
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    std::string policyData;
    int32_t userId100 = 100;
    ret = plugin->GetOthersMergePolicyData(TEST_ADMIN_NAME, userId100, policyData);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestAddSmsPolicyNumbersViaAshmemSuccess
 * @tc.desc: Test TelephonySmsPolicyPlugin::OnHandlePolicy reads number list from ashmem format.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestAddSmsPolicyNumbersViaAshmemSuccess, TestSize.Level1)
{
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestAddSmsPolicyNumbersEmptyList
 * @tc.desc: Adding SMS policy with an empty number list returns parameter verification failed.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestAddSmsPolicyNumbersEmptyList, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "outgoing", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestRemoveSmsPolicyNumbersSuccess
 * @tc.desc: Test TelephonySmsPolicyPlugin::OnHandlePolicy function sucess.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestRemoveSmsPolicyNumbersSuccess, TestSize.Level1)
{
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming", 0, numbers));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestRemoveSmsPolicyNumbersEmptyList
 * @tc.desc: Removing SMS policy with an empty number list returns parameter verification failed.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestRemoveSmsPolicyNumbersEmptyList, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::string policyData = R"({"outgoing":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "outgoing", 0, numbers));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestGetSmsPolicyNumbersSuccess
 * @tc.desc: Test TelephonySmsPolicyPlugin::GetSmsPolicyNumbers function sucess.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestGetSmsPolicyNumbersSuccess, TestSize.Level1)
{
    MessageParcel data;
    data.WriteString("incoming");
    data.WriteInt32(1);
    MessageParcel reply;
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::string policyData{""};
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
}

/**
 * @tc.name: TestAddSmsPolicyTrustBlockConflict
 * @tc.desc: Adding BLOCK_LIST while TRUST_LIST already exists for the same sms type returns conflict.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestAddSmsPolicyTrustBlockConflict, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string mergedPolicy = R"({"incoming":{"policyFlag":1,"numberList":["11111111"]}})";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(mergedPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("22222222");
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming",
        static_cast<int32_t>(PolicyFlag::BLOCK_LIST), numbers));

    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnHandlePolicySmsAndMmsDisallowed
 * @tc.desc: Test OnHandlePolicy when both PARAM_DISALLOWED_SMS and PARAM_DISALLOWED_MMS are true.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestOnHandlePolicySmsAndMmsDisallowed, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "true");
    system::SetParameter(PARAM_DISALLOWED_MMS, "true");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::ENTERPRISE_POLICES_DENIED);
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    system::SetParameter(PARAM_DISALLOWED_MMS, "false");
}

/**
 * @tc.name: TestOnHandlePolicyInvalidPolicyFlag
 * @tc.desc: Test OnHandlePolicy rejects invalid policy flag (not BLOCK_LIST or TRUST_LIST).
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestOnHandlePolicyInvalidPolicyFlag, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    system::SetParameter(PARAM_DISALLOWED_MMS, "false");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming", 2, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnHandlePolicyInvalidAshmemDataSize
 * @tc.desc: Test OnHandlePolicy with invalid ashmem data size (<=0).
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestOnHandlePolicyInvalidAshmemDataSize, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    system::SetParameter(PARAM_DISALLOWED_MMS, "false");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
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
 * @tc.desc: Test OnHandlePolicy with ashmem data size exceeding max capacity.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestOnHandlePolicyAshmemTooLarge, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    system::SetParameter(PARAM_DISALLOWED_MMS, "false");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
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
 * @tc.desc: Test OnHandlePolicy when ReadAshmem returns null (data size positive but no ashmem written).
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestOnHandlePolicyNullAshmem, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    system::SetParameter(PARAM_DISALLOWED_MMS, "false");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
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
 * @tc.desc: Test OnHandlePolicy with invalid operate type (GET) returns EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestOnHandlePolicyInvalidOperateType, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    system::SetParameter(PARAM_DISALLOWED_MMS, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::EXECUTE_TIME_OUT);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestRemoveSmsPolicyTypeNotFound
 * @tc.desc: Test removing a policy type that doesn't exist in current policies returns PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestRemoveSmsPolicyTypeNotFound, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    system::SetParameter(PARAM_DISALLOWED_MMS, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "outgoing", 0, numbers));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestRemoveSmsPolicyFlagMismatch
 * @tc.desc: Test removing a policy with mismatched flag returns PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestRemoveSmsPolicyFlagMismatch, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    system::SetParameter(PARAM_DISALLOWED_MMS, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    numbers.push_back("11111111");
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming",
        static_cast<int32_t>(PolicyFlag::TRUST_LIST), numbers));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    IPolicyManager::policyManagerInstance_ = nullptr;
}

/**
 * @tc.name: TestOnAdminRemoveValidMergeData
 * @tc.desc: Test OnAdminRemove with valid merge data returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestOnAdminRemoveValidMergeData, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    system::SetParameter(PARAM_DISALLOWED_MMS, "false");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::string mergeData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    ErrCode ret = plugin->OnAdminRemove(TEST_ADMIN_NAME, "", mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestOnAdminRemoveInvalidMergeData
 * @tc.desc: Test OnAdminRemove with invalid merge data (deserialize fails).
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestOnAdminRemoveInvalidMergeData, TestSize.Level1)
{
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::string invalidMergeData = "invalid_json";
    ErrCode ret = plugin->OnAdminRemove(TEST_ADMIN_NAME, "", invalidMergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestIsTrustBlockConflictNoConflict
 * @tc.desc: Test IsTrustBlockConflict returns false when same flag or policy type not found.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestIsTrustBlockConflictNoConflict, TestSize.Level1)
{
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::map<std::string, TelephonySmsPolicyType> mergePolicies;
    TelephonySmsPolicyType policyType;
    policyType.policyFlag = static_cast<int32_t>(PolicyFlag::BLOCK_LIST);
    policyType.numberList = {"11111111"};
    mergePolicies["incoming"] = policyType;
    bool result = plugin->IsTrustBlockConflict("incoming", static_cast<int32_t>(PolicyFlag::BLOCK_LIST), mergePolicies);
    ASSERT_FALSE(result);
    result = plugin->IsTrustBlockConflict("outgoing", static_cast<int32_t>(PolicyFlag::BLOCK_LIST), mergePolicies);
    ASSERT_FALSE(result);
}

/**
 * @tc.name: TestAddSmsPolicyNumbersExceedSingleLimit
 * @tc.desc: Adding SMS policy numbers with more than the single-call limit returns POLICY_LIST_OVER_SIZE.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestAddSmsPolicyNumbersExceedSingleLimit, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    HandlePolicyData handlePolicyData{"", "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    for (uint32_t i = 0; i <= EdmConstants::SmsPolicy::NUMBER_LIST_MAX_SIZE; i++) {
        numbers.push_back(std::to_string(i));
    }
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming", 0, numbers));
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
}

/**
 * @tc.name: TestRemoveSmsPolicyNumbersExceedSingleLimit
 * @tc.desc: Removing SMS policy numbers with more than the single-call limit returns POLICY_LIST_OVER_SIZE.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestRemoveSmsPolicyNumbersExceedSingleLimit, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::string policyData = R"({"incoming":{"policyFlag":0,"numberList":["11111111"]}})";
    HandlePolicyData handlePolicyData{policyData, "", false};
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> numbers;
    for (uint32_t i = 0; i <= EdmConstants::SmsPolicy::NUMBER_LIST_MAX_SIZE; i++) {
        numbers.push_back(std::to_string(i));
    }
    ASSERT_TRUE(BuildSmsAshmemPolicyData(data, "incoming", 0, numbers));
    uint32_t code = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::TELEPHONY_SMS_POLICY);
    ErrCode ret = plugin->OnHandlePolicy(code, data, reply, handlePolicyData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
}

/**
 * @tc.name: TestAddSmsPolicyNumbersExceedTotalLimit
 * @tc.desc: Adding SMS policy numbers making the total list exceed the limit returns POLICY_LIST_OVER_SIZE.
 * @tc.type: FUNC
 */
HWTEST_F(TelephonySmsPolicyPluginTest, TestAddSmsPolicyNumbersExceedTotalLimit, TestSize.Level1)
{
    system::SetParameter(PARAM_DISALLOWED_SMS, "false");
    MockPolicyManager mockPolicyManager;
    IPolicyManager::policyManagerInstance_ = &mockPolicyManager;
    std::string emptyPolicy = "";
    EXPECT_CALL(mockPolicyManager, GetPolicy(_, _, _, _))
        .WillRepeatedly(DoAll(SetArgReferee<2>(emptyPolicy), Return(ERR_OK)));

    std::shared_ptr<TelephonySmsPolicyPlugin> plugin = std::make_shared<TelephonySmsPolicyPlugin>();
    std::map<std::string, TelephonySmsPolicyType> policies;
    std::map<std::string, TelephonySmsPolicyType> mergePolicies;
    TelephonySmsPolicyType currentPolicy;
    currentPolicy.policyFlag = static_cast<int32_t>(PolicyFlag::BLOCK_LIST);
    for (uint32_t i = 0; i < EdmConstants::SmsPolicy::NUMBER_LIST_TOTAL_MAX_SIZE - 100; i++) {
        currentPolicy.numberList.push_back(std::to_string(i));
    }
    policies["incoming"] = currentPolicy;

    std::vector<std::string> addList;
    for (uint32_t i = 0; i < 200; i++) {
        addList.push_back("add" + std::to_string(i));
    }
    ErrCode ret = plugin->AddCurrentAndMergePolicy(policies, mergePolicies, "incoming",
        static_cast<int32_t>(PolicyFlag::BLOCK_LIST), addList);
    ASSERT_TRUE(ret == EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    IPolicyManager::policyManagerInstance_ = nullptr;
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
