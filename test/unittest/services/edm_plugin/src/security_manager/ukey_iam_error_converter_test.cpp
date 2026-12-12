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

#include "ukey_iam_error_converter.h"
#include "edm_errors.h"
#include "utils.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {

class UkeyIamErrorConverterTest : public testing::Test {
protected:
    static void SetUpTestSuite(void)
    {
        Utils::SetEdmInitialEnv();
    }

    static void TearDownTestSuite(void)
    {
        Utils::ResetTokenTypeAndUid();
        ASSERT_TRUE(Utils::IsOriginalUTEnv());
        std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
    }
};

/**
 * @tc.name: TestConvertIamErrorAccountCommonInvalidParameter
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_ACCOUNT_COMMON_INVALID_PARAMETER to PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorAccountCommonInvalidParameter, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_ACCOUNT_COMMON_INVALID_PARAMETER, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorAccountCommonAccountNotExist
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_ACCOUNT_COMMON_ACCOUNT_NOT_EXIST_ERROR to PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorAccountCommonAccountNotExist, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_ACCOUNT_COMMON_ACCOUNT_NOT_EXIST_ERROR, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorInvalidParameters
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_INVALID_PARAMETERS to PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorInvalidParameters, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_INVALID_PARAMETERS, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorAuthTokenCheckFailed
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_AUTH_TOKEN_CHECK_FAILED to PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorAuthTokenCheckFailed, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_AUTH_TOKEN_CHECK_FAILED, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorTokenAuthFailed
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_TOKEN_AUTH_FAILED to PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorTokenAuthFailed, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_TOKEN_AUTH_FAILED, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorNotEnrolled
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_NOT_ENROLLED to PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorNotEnrolled, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_NOT_ENROLLED, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorNoValidCredential
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_NO_VALID_CREDENTIAL to PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorNoValidCredential, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_NO_VALID_CREDENTIAL, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorCredentialNumberReachLimit
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_CREDENTIAL_NUMBER_REACH_LIMIT to PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorCredentialNumberReachLimit, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_CREDENTIAL_NUMBER_REACH_LIMIT, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorSessionTimeout
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_SESSION_TIMEOUT to EDM_ERR_UKEY_TIMEOUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorSessionTimeout, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_SESSION_TIMEOUT, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EDM_ERR_UKEY_TIMEOUT);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorTokenTimeout
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_TOKEN_TIMEOUT to EDM_ERR_UKEY_TIMEOUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorTokenTimeout, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_TOKEN_TIMEOUT, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EDM_ERR_UKEY_TIMEOUT);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorAuthTokenExpired
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_AUTH_TOKEN_EXPIRED to EDM_ERR_UKEY_TIMEOUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorAuthTokenExpired, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_AUTH_TOKEN_EXPIRED, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EDM_ERR_UKEY_TIMEOUT);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorTimeout
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_TIMEOUT to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorTimeout, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_TIMEOUT, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestConvertIamErrorGeneralError
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_GENERAL_ERROR to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorGeneralError, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_GENERAL_ERROR, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestConvertIamErrorHardwareNotSupported
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_HARDWARE_NOT_SUPPORTED to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorHardwareNotSupported, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_HARDWARE_NOT_SUPPORTED, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestConvertIamErrorBusy
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_BUSY to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorBusy, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_BUSY, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestConvertIamErrorIpcError
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_IPC_ERROR to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorIpcError, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_IPC_ERROR, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestConvertIamErrorCheckPermissionFailed
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_CHECK_PERMISSION_FAILED to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorCheckPermissionFailed, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_CHECK_PERMISSION_FAILED, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestConvertIamErrorAccountCommonRemoteDied
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_ACCOUNT_COMMON_REMOTE_DIED to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorAccountCommonRemoteDied, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_ACCOUNT_COMMON_REMOTE_DIED, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestConvertIamErrorAccountCommonBusy
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_ACCOUNT_COMMON_BUSY to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorAccountCommonBusy, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_ACCOUNT_COMMON_BUSY, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestConvertIamErrorAccountCommonOperationFail
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_ACCOUNT_COMMON_OPERATION_FAIL to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorAccountCommonOperationFail, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_ACCOUNT_COMMON_OPERATION_FAIL, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestConvertIamErrorUnknownErrorCode
 * @tc.desc: Test ConvertIamError maps an unknown error code to PARAMETER_VERIFICATION_FAILED (default case).
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorUnknownErrorCode, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(99999, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

/**
 * @tc.name: TestConvertIamErrorIamFail
 * @tc.desc: Test ConvertIamError maps UKEY_ERR_IAM_FAIL (value 1, not in switch) to default case.
 * @tc.type: FUNC
 */
HWTEST_F(UkeyIamErrorConverterTest, TestConvertIamErrorIamFail, TestSize.Level1)
{
    std::string errMsg;
    ErrCode ret = ConvertIamError(UKEY_ERR_IAM_FAIL, errMsg);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ASSERT_FALSE(errMsg.empty());
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
