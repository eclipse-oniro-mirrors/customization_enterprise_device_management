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
#include "get_usb_device_infos_plugin.h"
#undef private
#undef protected

#include <gtest/gtest.h>

#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "usb_device_info.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
class GetUsbDeviceInfosPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);
    static void TearDownTestSuite(void);
};

void GetUsbDeviceInfosPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void GetUsbDeviceInfosPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
}

/**
 * @tc.name: TestOnGetPolicyCallUsb
 * @tc.desc: Test GetUsbDeviceInfosPlugin::OnGetPolicy calls USB GetAllDevices.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbDeviceInfosPluginTest, TestOnGetPolicyCallUsb, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    std::shared_ptr<IPlugin> plugin = std::make_shared<GetUsbDeviceInfosPlugin>();
    std::string policyData;
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK || ret == EdmReturnErrCode::EXECUTE_TIME_OUT);
    if (ret == ERR_OK) {
        ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
        ASSERT_GE(reply.ReadUint32(), 0u);
    }
}
/**
 * @tc.name: TestQueryUsbDeviceInfos
 * @tc.desc: Test GetUsbDeviceInfosPlugin::QueryUsbDeviceInfos directly.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbDeviceInfosPluginTest, TestQueryUsbDeviceInfos, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbDeviceInfosPlugin>();
    std::vector<UsbDeviceInfo> infos;
    ErrCode ret = plugin->QueryUsbDeviceInfos(infos);
    ASSERT_TRUE(ret == ERR_OK);
}

/**
 * @tc.name: TestToKitInterfaceInfo
 * @tc.desc: Test GetUsbDeviceInfosPlugin::ToKitInterfaceInfo conversion.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbDeviceInfosPluginTest, TestToKitInterfaceInfo, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbDeviceInfosPlugin>();
    USB::UsbInterfaceInfo usbIface;
    usbIface.interfaceId = 1;
    usbIface.protocol = 2;
    usbIface.interfaceClass = 3;
    usbIface.subClass = 4;
    usbIface.authorized = true;
    USBInterfaceInfo iface = plugin->ToKitInterfaceInfo(usbIface);
    ASSERT_EQ(iface.id, 1);
    ASSERT_EQ(iface.protocol, 2);
    ASSERT_EQ(iface.clazz, 3);
    ASSERT_EQ(iface.subClass, 4);
    ASSERT_TRUE(iface.isMount);
}

/**
 * @tc.name: TestBuildSyntheticConfig
 * @tc.desc: Test GetUsbDeviceInfosPlugin::BuildSyntheticConfig with interfaces.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbDeviceInfosPluginTest, TestBuildSyntheticConfig, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbDeviceInfosPlugin>();
    USB::UsbDeviceInfo usbInfo;
    usbInfo.authorized = true;
    USB::UsbInterfaceInfo usbIface;
    usbIface.interfaceId = 10;
    usbIface.protocol = 20;
    usbIface.interfaceClass = 30;
    usbIface.subClass = 40;
    usbInfo.interfaces.push_back(usbIface);
    USBConfigurationInfo config = plugin->BuildSyntheticConfig(usbInfo);
    ASSERT_EQ(config.id, 1);
    ASSERT_TRUE(config.isMount);
    ASSERT_EQ(config.interfaces.size(), 1);
    ASSERT_EQ(config.interfaces[0].id, 10);
    ASSERT_EQ(config.interfaces[0].protocol, 20);
    ASSERT_EQ(config.interfaces[0].clazz, 30);
    ASSERT_EQ(config.interfaces[0].subClass, 40);
}

/**
 * @tc.name: TestToKitDeviceInfo
 * @tc.desc: Test GetUsbDeviceInfosPlugin::ToKitDeviceInfo conversion.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbDeviceInfosPluginTest, TestToKitDeviceInfo, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbDeviceInfosPlugin>();
    USB::UsbDeviceInfo usbInfo;
    usbInfo.busNum = 5;
    usbInfo.devAddr = 6;
    usbInfo.serial = "serial123";
    usbInfo.manufacturerName = "manufacturer";
    usbInfo.productName = "product";
    usbInfo.vendorId = 100;
    usbInfo.productId = 200;
    usbInfo.deviceClass = 8;
    usbInfo.subClass = 1;
    usbInfo.protocol = 2;
    usbInfo.authorized = true;
    USB::UsbInterfaceInfo usbIface;
    usbIface.interfaceId = 1;
    usbIface.protocol = 2;
    usbIface.interfaceClass = 3;
    usbIface.subClass = 4;
    usbInfo.interfaces.push_back(usbIface);
    UsbDeviceInfo info = plugin->ToKitDeviceInfo(usbInfo);
    ASSERT_EQ(info.busNum, 5);
    ASSERT_EQ(info.devAddress, 6);
    ASSERT_TRUE(info.serial == "serial123");
    ASSERT_TRUE(info.manufacturerName == "manufacturer");
    ASSERT_TRUE(info.productName == "product");
    ASSERT_EQ(info.vendorId, 100);
    ASSERT_EQ(info.productId, 200);
    ASSERT_EQ(info.clazz, 8);
    ASSERT_EQ(info.subClass, 1);
    ASSERT_EQ(info.protocol, 2);
    ASSERT_TRUE(info.isMount);
    ASSERT_EQ(info.configs.size(), 1);
    ASSERT_EQ(info.configs[0].interfaces.size(), 1);
}

/**
 * @tc.name: TestOnGetPolicyReplyFormat
 * @tc.desc: Test GetUsbDeviceInfosPlugin::OnGetPolicy reply format when USB returns empty.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbDeviceInfosPluginTest, TestOnGetPolicyReplyFormat, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    auto plugin = std::make_shared<GetUsbDeviceInfosPlugin>();
    std::string policyData;
    ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    if (ret == ERR_OK) {
        ASSERT_TRUE(reply.ReadInt32() == ERR_OK);
        reply.ReadUint32();
    }
}

/**
 * @tc.name: TestPluginConstruction
 * @tc.desc: Test GetUsbDeviceInfosPlugin construction and policy code.
 * @tc.type: FUNC
 */
HWTEST_F(GetUsbDeviceInfosPluginTest, TestPluginConstruction, TestSize.Level1)
{
    auto plugin = std::make_shared<GetUsbDeviceInfosPlugin>();
    ASSERT_TRUE(plugin != nullptr);
    ASSERT_TRUE(plugin->policyCode_ == static_cast<uint32_t>(EdmInterfaceCode::GET_USB_DEVICE_INFOS));
    ASSERT_FALSE(plugin->needSave_);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
