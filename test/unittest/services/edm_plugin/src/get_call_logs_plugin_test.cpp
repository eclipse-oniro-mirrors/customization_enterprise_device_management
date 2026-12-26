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
#include <variant>
#include <vector>

#include "datashare_predicates.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_log.h"
#include "func_code.h"
#include "get_call_logs_plugin.h"
#include "message_parcel.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {

static std::vector<std::string> GetEndsWithValues(const DataShare::DataSharePredicates &predicates,
    const std::string &field)
{
    constexpr size_t endWithParamCount = 2;
    constexpr size_t endWithFieldIndex = 0;
    constexpr size_t endWithValueIndex = 1;
    std::vector<std::string> values;
    for (const auto &item : predicates.GetOperationList()) {
        if (item.operation != DataShare::END_WITH) {
            continue;
        }
        std::vector<std::string> params;
        for (const auto &param : item.singleParams) {
            if (std::holds_alternative<std::string>(param)) {
                params.push_back(std::get<std::string>(param));
            }
        }
        if (params.size() < endWithParamCount) {
            continue;
        }
        if (params[endWithFieldIndex] == field) {
            values.push_back(params[endWithValueIndex]);
        } else if (params[endWithValueIndex] == field) {
            values.push_back(params[endWithFieldIndex]);
        }
    }
    return values;
}

class GetCallLogsPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);
    static void TearDownTestSuite(void);
};

void GetCallLogsPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void GetCallLogsPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestOnGetPolicy_StartGreaterThanEnd_Fail
 * @tc.desc: Test OnGetPolicy when startTime is greater than endTime.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_StartGreaterThanEnd_Fail, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(100);
    data.WriteInt64(50);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_NegativeStartTime_Fail
 * @tc.desc: Test OnGetPolicy when startTime is negative.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_NegativeStartTime_Fail, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(-1);
    data.WriteInt64(100);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_NegativeEndTime_Fail
 * @tc.desc: Test OnGetPolicy when endTime is negative.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_NegativeEndTime_Fail, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(100);
    data.WriteInt64(-1);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_TimeRangeExceeds31Days_Fail
 * @tc.desc: Test OnGetPolicy when time range exceeds 31 days.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_TimeRangeExceeds31Days_Fail, TestSize.Level1)
{
    int64_t endTime = 2000000000;
    int64_t startTime = endTime - (32LL * 24 * 60 * 60);
    MessageParcel data;
    data.WriteInt64(startTime);
    data.WriteInt64(endTime);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_EmptyTelephoneNumber_Fail
 * @tc.desc: Test OnGetPolicy when hasTelephoneNumber is true but telephoneNumber is empty.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_EmptyTelephoneNumber_Fail, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(100);
    data.WriteInt64(200);
    data.WriteBool(true);
    data.WriteString("");
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_Exactly31Days_PassValidation
 * @tc.desc: Test OnGetPolicy when time range is exactly 31 days (boundary, passes validation).
 *           Validates that the boundary is inclusive — 31 days should NOT trigger the range check.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_Exactly31Days_PassValidation, TestSize.Level1)
{
    int64_t endTime = 2000000000;
    int64_t startTime = endTime - (31LL * 24 * 60 * 60);
    MessageParcel data;
    data.WriteInt64(startTime);
    data.WriteInt64(endTime);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_NE(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_ValidTimeNoTelephoneNumber_PassValidation
 * @tc.desc: Test OnGetPolicy with valid time range and no telephoneNumber filter.
 *           Passes parameter validation (does not return PARAMETER_VERIFICATION_FAILED).
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_ValidTimeNoTelephoneNumber_PassValidation, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(100);
    data.WriteInt64(200);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_NE(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_ValidTimeWithTelephoneNumber_PassValidation
 * @tc.desc: Test OnGetPolicy with valid time range and a non-empty telephoneNumber.
 *           Passes parameter validation (does not return PARAMETER_VERIFICATION_FAILED).
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_ValidTimeWithTelephoneNumber_PassValidation, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(100);
    data.WriteInt64(200);
    data.WriteBool(true);
    data.WriteString("13800138000");
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    EXPECT_NE(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestBuildPredicates_WithTelephoneNumber_UsesSuffixMatch
 * @tc.desc: Test BuildPredicates uses suffix match (END_WITH) for telephone number, consistent with SMS.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestBuildPredicates_WithTelephoneNumber_UsesSuffixMatch, TestSize.Level1)
{
    TelephonyQueryConfig config;
    config.startTime = 100;
    config.endTime = 200;
    config.hasTelephoneNumber = true;
    config.telephoneNumber = "13800138000";

    auto predicates = GetCallLogsPlugin::BuildPredicates(config);
    auto values = GetEndsWithValues(predicates, "phone_number");
    ASSERT_EQ(values.size(), 1);
    EXPECT_EQ(values[0], "13800138000");
}

/**
 * @tc.name: TestBuildPredicates_WithoutTelephoneNumber_NoNumberFilter
 * @tc.desc: Test BuildPredicates does not add telephone number filter when hasTelephoneNumber is false.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestBuildPredicates_WithoutTelephoneNumber_NoNumberFilter, TestSize.Level1)
{
    TelephonyQueryConfig config;
    config.startTime = 100;
    config.endTime = 200;
    config.hasTelephoneNumber = false;

    auto predicates = GetCallLogsPlugin::BuildPredicates(config);
    EXPECT_TRUE(GetEndsWithValues(predicates, "phone_number").empty());
}

/**
 * @tc.name: TestBuildPredicates_EmptyTelephoneNumber_NoNumberFilter
 * @tc.desc: Test BuildPredicates does not add telephone number filter when telephoneNumber is empty.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestBuildPredicates_EmptyTelephoneNumber_NoNumberFilter, TestSize.Level1)
{
    TelephonyQueryConfig config;
    config.startTime = 100;
    config.endTime = 200;
    config.hasTelephoneNumber = true;

    auto predicates = GetCallLogsPlugin::BuildPredicates(config);
    EXPECT_TRUE(GetEndsWithValues(predicates, "phone_number").empty());
}

/**
 * @tc.name: TestOnGetPolicy_ValidQueryPathWithTelephone
 * @tc.desc: Test OnGetPolicy with valid time range and telephone number reaches the query path.
 *           After passing validation, the query is attempted and fails in UT env.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_ValidQueryPathWithTelephone, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(100);
    data.WriteInt64(200);
    data.WriteBool(true);
    data.WriteString("13800138000");
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    ASSERT_NE(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_ValidQueryPathNoTelephone
 * @tc.desc: Test OnGetPolicy with valid time range and no telephone filter reaches the query path.
 *           After passing validation, the query is attempted and fails in UT env.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_ValidQueryPathNoTelephone, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(100);
    data.WriteInt64(200);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    ASSERT_NE(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_StartEqualsEnd
 * @tc.desc: Test OnGetPolicy when startTime equals endTime (boundary case, valid).
 *           Passes validation and reaches the query path.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_StartEqualsEnd, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(1000);
    data.WriteInt64(1000);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    ASSERT_NE(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_ZeroStartTimeZeroEndTime
 * @tc.desc: Test OnGetPolicy with startTime=0 and endTime=0 (edge case, valid).
 *           Passes validation and reaches the query path.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_ZeroStartTimeZeroEndTime, TestSize.Level1)
{
    MessageParcel data;
    data.WriteInt64(0);
    data.WriteInt64(0);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    ASSERT_NE(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_Exactly31DaysWithTelephone
 * @tc.desc: Test OnGetPolicy with exactly 31-day range and telephone number (boundary, passes validation).
 *           Reaches the query path after validation.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_Exactly31DaysWithTelephone, TestSize.Level1)
{
    int64_t endTime = 2000000000;
    int64_t startTime = endTime - (31LL * 24 * 60 * 60);
    MessageParcel data;
    data.WriteInt64(startTime);
    data.WriteInt64(endTime);
    data.WriteBool(true);
    data.WriteString("13800138000");
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    ASSERT_NE(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicy_LargeValidRangeNoTelephone
 * @tc.desc: Test OnGetPolicy with a large but valid time range (30 days, just under 31-day limit).
 *           Passes validation and reaches the query path.
 * @tc.type: FUNC
 */
HWTEST_F(GetCallLogsPluginTest, TestOnGetPolicy_LargeValidRangeNoTelephone, TestSize.Level1)
{
    int64_t endTime = 2000000000;
    int64_t startTime = endTime - (30LL * 24 * 60 * 60);
    MessageParcel data;
    data.WriteInt64(startTime);
    data.WriteInt64(endTime);
    data.WriteBool(false);
    MessageParcel reply;
    std::string policyData;
    auto plugin = std::make_shared<GetCallLogsPlugin>();
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, EdmConstants::DEFAULT_USER_ID);
    ASSERT_NE(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
