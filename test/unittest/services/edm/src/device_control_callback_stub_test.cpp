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

#include "device_control_callback_stub.h"
#include "usb_device_control_event_adapter.h"

#include <gtest/gtest.h>

#include "edm_constants.h"
#include "edm_errors.h"
#include "event_subscription_manager.h"
#include "usb_device.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
constexpr uint32_t COMMAND_INVALID = 999;
const std::u16string VALID_DESCRIPTOR = u"ohos.edm.UsbDeviceControlCallback";
const std::u16string INVALID_DESCRIPTOR = u"ohos.edm.InvalidCallback";
}

class TestDeviceControlCallbackStub : public DeviceControlCallbackStub {
public:
    explicit TestDeviceControlCallbackStub(UsbDeviceControlEventAdapter &owner)
        : DeviceControlCallbackStub(owner) {}

    bool nativeCall_{true};
    int32_t callerUid_{EdmConstants::USB_SERVICE_UID};

protected:
    bool IsNativeCaller() const override
    {
        return nativeCall_;
    }

    int32_t GetCallerUid() const override
    {
        return callerUid_;
    }
};

class DeviceControlCallbackStubTest : public testing::Test {
protected:
    void SetUp() override
    {
        adapter_ = std::make_unique<UsbDeviceControlEventAdapter>(
            EventSubscriptionManager::GetInstance());
        stub_ = new (std::nothrow) TestDeviceControlCallbackStub(*adapter_);
        ASSERT_NE(stub_, nullptr);
    }

    void TearDown() override
    {
        stub_ = nullptr;
        adapter_.reset();
    }

    void WriteValidToken(MessageParcel &data)
    {
        ASSERT_TRUE(data.WriteInterfaceToken(VALID_DESCRIPTOR));
    }

    void WriteAuthorizedPayload(MessageParcel &data, bool attached = false)
    {
        USB::UsbDevice device;
        ASSERT_TRUE(device.Marshalling(data));
        ASSERT_TRUE(data.WriteInt32(static_cast<int32_t>(USB::AuthorizeStatus::ENABLED)));
        ASSERT_TRUE(data.WriteBool(attached));
    }

    std::unique_ptr<UsbDeviceControlEventAdapter> adapter_;
    sptr<TestDeviceControlCallbackStub> stub_;
};

/**
 * @tc.name: OnRemoteRequest_InvalidDescriptor_ReturnsParamError
 * @tc.desc: Missing interface token should fail descriptor check.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceControlCallbackStubTest, OnRemoteRequest_InvalidDescriptor_ReturnsParamError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInt32(0));
    int32_t ret = stub_->OnRemoteRequest(USB_DEVICE_CONTROL_EVENT_CODE, data, reply, option);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::PARAM_ERROR));
}

/**
 * @tc.name: OnRemoteRequest_MismatchedDescriptor_ReturnsParamError
 * @tc.desc: Wrong interface token should fail descriptor check.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceControlCallbackStubTest, OnRemoteRequest_MismatchedDescriptor_ReturnsParamError, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(INVALID_DESCRIPTOR));
    int32_t ret = stub_->OnRemoteRequest(USB_DEVICE_CONTROL_EVENT_CODE, data, reply, option);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::PARAM_ERROR));
}

/**
 * @tc.name: OnRemoteRequest_InvalidCode_DelegatesToBase
 * @tc.desc: Valid token with unknown code should not succeed as device-control event.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceControlCallbackStubTest, OnRemoteRequest_InvalidCode_DelegatesToBase, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    WriteValidToken(data);
    int32_t ret = stub_->OnRemoteRequest(COMMAND_INVALID, data, reply, option);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.name: OnRemoteRequest_NonNativeCaller_PermissionDenied
 * @tc.desc: Non-native caller should be rejected.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceControlCallbackStubTest, OnRemoteRequest_NonNativeCaller_PermissionDenied, TestSize.Level1)
{
    stub_->nativeCall_ = false;
    stub_->callerUid_ = EdmConstants::USB_SERVICE_UID;

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    WriteValidToken(data);
    WriteAuthorizedPayload(data);

    int32_t ret = stub_->OnRemoteRequest(USB_DEVICE_CONTROL_EVENT_CODE, data, reply, option);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::PERMISSION_DENIED));
}

/**
 * @tc.name: OnRemoteRequest_NonUsbUid_PermissionDenied
 * @tc.desc: Native caller with non-USB uid should be rejected.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceControlCallbackStubTest, OnRemoteRequest_NonUsbUid_PermissionDenied, TestSize.Level1)
{
    stub_->nativeCall_ = true;
    stub_->callerUid_ = EdmConstants::EDM_UID;

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    WriteValidToken(data);
    WriteAuthorizedPayload(data);

    int32_t ret = stub_->OnRemoteRequest(USB_DEVICE_CONTROL_EVENT_CODE, data, reply, option);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::PERMISSION_DENIED));
}

/**
 * @tc.name: OnRemoteRequest_AuthorizedValidPayload_Success
 * @tc.desc: Native USB caller with valid payload should succeed.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceControlCallbackStubTest, OnRemoteRequest_AuthorizedValidPayload_Success, TestSize.Level1)
{
    stub_->nativeCall_ = true;
    stub_->callerUid_ = EdmConstants::USB_SERVICE_UID;

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    WriteValidToken(data);
    WriteAuthorizedPayload(data, false);

    int32_t ret = stub_->OnRemoteRequest(USB_DEVICE_CONTROL_EVENT_CODE, data, reply, option);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: OnRemoteRequest_AuthorizedAttachedPayload_Success
 * @tc.desc: Native USB caller with attached=true payload should succeed.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceControlCallbackStubTest, OnRemoteRequest_AuthorizedAttachedPayload_Success, TestSize.Level1)
{
    stub_->nativeCall_ = true;
    stub_->callerUid_ = EdmConstants::USB_SERVICE_UID;

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    WriteValidToken(data);
    WriteAuthorizedPayload(data, true);

    int32_t ret = stub_->OnRemoteRequest(USB_DEVICE_CONTROL_EVENT_CODE, data, reply, option);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: UnsubscribeEvent_NotRegistered_ReturnsTrue
 * @tc.desc: UnsubscribeEvent on an unregistered adapter is a no-op returning true without USB service access.
 * @tc.type: FUNC
 */
HWTEST_F(DeviceControlCallbackStubTest, UnsubscribeEvent_NotRegistered_ReturnsTrue, TestSize.Level1)
{
    EXPECT_TRUE(adapter_->UnsubscribeEvent());
    EXPECT_TRUE(adapter_->UnsubscribeEvent());
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
