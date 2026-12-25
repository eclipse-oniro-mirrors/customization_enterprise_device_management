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

#define protected public
#define private public
#include "get_usb_serial_number_plugin.h"
#undef private
#undef protected

#include <gtest/gtest.h>

#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const int32_t TEST_BUS_NUM = 1;
const int32_t TEST_DEV_ADDRESS = 1;
const int32_t TEST_BUS_NUM_NEGATIVE = -1;
const int32_t TEST_DEV_ADDRESS_NEGATIVE = -1;

class GetUsbSerialNumberPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);

    static void TearDownTestSuite(void);
};

void GetUsbSerialNumberPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void GetUsbSerialNumberPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestOnGetPolicyGetDevicesFail
 * @tc.desc: Test GetUsbSerialNumberPlugin::OnGetPolicy when UsbSrvClient::GetDevices fails.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbSerialNumberPluginTest, TestOnGetPolicyGetDevicesFail, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbSerialNumberPlugin>();
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(TEST_BUS_NUM_NEGATIVE);
    data.WriteInt32(TEST_DEV_ADDRESS_NEGATIVE);
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicyWithOneParams
 * @tc.desc: Test GetUsbSerialNumberPlugin::OnGetPolicy with busNum=1 and devAddress=1.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbSerialNumberPluginTest, TestOnGetPolicyWithOneParams, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbSerialNumberPlugin>();
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(TEST_BUS_NUM);
    data.WriteInt32(TEST_DEV_ADDRESS);
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    /*
     * busNum/devAddress are well-formed, so which code comes back is the USB service's call: boards
     * that carry a device at this pair answer ERR_OK, a query that runs and matches nothing answers
     * PARAMETER_VERIFICATION_FAILED, and x86_64_virt, which has no usb_service SA, answers
     * GET_USB_SERIAL_NUMBER_FAILED. What is not environment-dependent is the encoding, and that is
     * what this case pins: the int32 first in the reply must be the very code the plugin returned,
     * and a success must also carry the serial string it promised. A reply that disagrees with its
     * own return code therefore fails here rather than passing on a bare OR.
     */
    ASSERT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED ||
        ret == EdmReturnErrCode::GET_USB_SERIAL_NUMBER_FAILED);

    int32_t replyCode = 0;
    ASSERT_TRUE(reply.ReadInt32(replyCode));
    ASSERT_EQ(static_cast<ErrCode>(replyCode), ret);
    std::string serial;
    if (ret == ERR_OK) {
        ASSERT_TRUE(reply.ReadString(serial));
    }
}
/**
 * @tc.name: TestOnGetPolicyReplyFormatFail
 * @tc.desc: Test GetUsbSerialNumberPlugin::OnGetPolicy reply format when query fails.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbSerialNumberPluginTest, TestOnGetPolicyReplyFormatFail, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbSerialNumberPlugin>();
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(TEST_BUS_NUM_NEGATIVE);
    data.WriteInt32(TEST_DEV_ADDRESS_NEGATIVE);
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    int32_t replyCode = 0;
    ASSERT_TRUE(reply.ReadInt32(replyCode));
    ASSERT_EQ(static_cast<ErrCode>(replyCode), EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnGetPolicyZeroParams
 * @tc.desc: Test GetUsbSerialNumberPlugin::OnGetPolicy with busNum=0 and devAddress=0.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbSerialNumberPluginTest, TestOnGetPolicyZeroParams, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbSerialNumberPlugin>();
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(0);
    data.WriteInt32(0);
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    /*
     * Zero is rejected at the plugin entry now, so unlike the well-formed-value cases this one has a
     * single correct answer on every device and is asserted as such.
     */
    ASSERT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    int32_t replyCode = 0;
    ASSERT_TRUE(reply.ReadInt32(replyCode));
    ASSERT_EQ(static_cast<ErrCode>(replyCode), ret);
}

/**
 * @tc.name: TestOnGetPolicyLargeParams
 * @tc.desc: Test GetUsbSerialNumberPlugin::OnGetPolicy with large busNum and devAddress values.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbSerialNumberPluginTest, TestOnGetPolicyLargeParams, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbSerialNumberPlugin>();
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(999);
    data.WriteInt32(999);
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    /*
     * No host ever numbers a USB bus as 999 and no device is enumerated at address 999, so ERR_OK is
     * not an accepted answer here: a serial for this pair would mean the query matched something it
     * should not have, or a downstream failure got mapped to success. The case only tolerates the two
     * honest outcomes, and requires the reply to carry that same code.
     */
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED ||
        ret == EdmReturnErrCode::GET_USB_SERIAL_NUMBER_FAILED);

    int32_t replyCode = 0;
    ASSERT_TRUE(reply.ReadInt32(replyCode));
    ASSERT_EQ(static_cast<ErrCode>(replyCode), ret);
}

/**
 * @tc.name: TestPluginConstruction
 * @tc.desc: Test GetUsbSerialNumberPlugin construction and policy code.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbSerialNumberPluginTest, TestPluginConstruction, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbSerialNumberPlugin>();
    ASSERT_TRUE(plugin != nullptr);
    ASSERT_TRUE(plugin->policyCode_ == static_cast<uint32_t>(EdmInterfaceCode::GET_USB_SERIAL_NUMBER));
    ASSERT_FALSE(plugin->needSave_);
}

/**
 * @tc.name: TestOnGetPolicyReplyWithSerial
 * @tc.desc: Test GetUsbSerialNumberPlugin::OnGetPolicy checks reply contains serial on success.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbSerialNumberPluginTest, TestOnGetPolicyReplyWithSerial, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbSerialNumberPlugin>();
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(TEST_BUS_NUM);
    data.WriteInt32(TEST_DEV_ADDRESS);
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    int32_t replyCode = 0;
    ASSERT_TRUE(reply.ReadInt32(replyCode));
    ASSERT_EQ(static_cast<ErrCode>(replyCode), ret);
    if (ret == ERR_OK) {
        std::string serial;
        ASSERT_TRUE(reply.ReadString(serial));
    }
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS