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

#include "device_control_callback_stub_fuzzer.h"

#include <new>

#include "common_fuzzer.h"
#include "device_control_callback_stub.h"
#include "edm_constants.h"
#include "event_subscription_manager.h"
#include "i_event_source_adapter.h"
#include "message_option.h"
#include "message_parcel.h"
#include "usb_device.h"
#include "usb_device_control_event_adapter.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr int32_t INT32_COUNT = 12;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT;
const std::u16string VALID_DESCRIPTOR = u"ohos.edm.UsbDeviceControlCallback";
const std::u16string INVALID_DESCRIPTOR = u"ohos.edm.InvalidCallback";

// The callback is triggered by usb_manager only on physical USB attach/detach. The fuzz environment has no
// USB service or device, so fuzz data is fed into the parsing entry and the functional interfaces are
// called directly instead of simulating hot-plug.
class FuzzDeviceControlCallbackStub : public DeviceControlCallbackStub {
public:
    explicit FuzzDeviceControlCallbackStub(UsbDeviceControlEventAdapter &owner)
        : DeviceControlCallbackStub(owner)
    {
    }

    bool nativeCall_ = true;
    int32_t callerUid_ = 0;

protected:
    // In-process OnRemoteRequest cannot obtain the real usb_manager caller identity; override to drive the
    // identity check branches (same approach as device_control_callback_stub_test.cpp).
    bool IsNativeCaller() const override
    {
        return nativeCall_;
    }

    int32_t GetCallerUid() const override
    {
        return callerUid_;
    }
};

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

int32_t CallRemoteRequest(DeviceControlCallbackStub &stub, uint32_t code, MessageParcel &data)
{
    MessageParcel reply;
    MessageOption option;
    return stub.OnRemoteRequest(code, data, reply, option);
}

USB::UsbDevice *ParseUsbDevice(const uint8_t *data, size_t size)
{
    MessageParcel parcel;
    if (!parcel.WriteBuffer(data, size)) {
        return nullptr;
    }
    return USB::UsbDevice::Unmarshalling(parcel);
}

void FuzzCallbackRequest(DeviceControlCallbackStub &stub, USB::UsbDevice *device,
    const uint8_t *data, const size_t size, int32_t &pos)
{
    int32_t statusChoice = CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR;
    bool attached = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    uint32_t code = USB_DEVICE_CONTROL_EVENT_CODE;
    if (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR == 0) {
        code = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data, pos, size));
    }

    MessageParcel invalidToken;
    invalidToken.WriteInterfaceToken(INVALID_DESCRIPTOR);
    CallRemoteRequest(stub, USB_DEVICE_CONTROL_EVENT_CODE, invalidToken);

    MessageParcel noToken;
    noToken.WriteInt32(0);
    CallRemoteRequest(stub, USB_DEVICE_CONTROL_EVENT_CODE, noToken);

    MessageParcel rawParcel;
    rawParcel.WriteInterfaceToken(VALID_DESCRIPTOR);
    rawParcel.WriteBuffer(data, size);
    rawParcel.WriteInt32(statusChoice);
    rawParcel.WriteBool(attached);
    CallRemoteRequest(stub, code, rawParcel);

    MessageParcel validParcel;
    validParcel.WriteInterfaceToken(VALID_DESCRIPTOR);
    USB::UsbDevice emptyDevice;
    if (device != nullptr) {
        device->Marshalling(validParcel);
    } else {
        emptyDevice.Marshalling(validParcel);
    }
    validParcel.WriteInt32(statusChoice);
    validParcel.WriteBool(attached);
    CallRemoteRequest(stub, USB_DEVICE_CONTROL_EVENT_CODE, validParcel);
}

void FuzzAdapter(UsbDeviceControlEventAdapter &adapter)
{
    (void)adapter.GetAdapterType();
    adapter.SubscribeEvent();
    adapter.UnsubscribeEvent();
}

void FuzzStubVariants(UsbDeviceControlEventAdapter &adapter, USB::UsbDevice *device,
    const uint8_t *data, size_t size, int32_t &pos)
{
    sptr<FuzzDeviceControlCallbackStub> allowStub = new (std::nothrow) FuzzDeviceControlCallbackStub(adapter);
    if (allowStub != nullptr) {
        allowStub->nativeCall_ = true;
        allowStub->callerUid_ = EdmConstants::USB_SERVICE_UID;
        FuzzCallbackRequest(*allowStub, device, data, size, pos);
    }
    sptr<FuzzDeviceControlCallbackStub> denyStub = new (std::nothrow) FuzzDeviceControlCallbackStub(adapter);
    if (denyStub != nullptr) {
        denyStub->nativeCall_ = false;
        denyStub->callerUid_ = EdmConstants::USB_SERVICE_UID;
        FuzzCallbackRequest(*denyStub, device, data, size, pos);
    }
    sptr<FuzzDeviceControlCallbackStub> uidStub = new (std::nothrow) FuzzDeviceControlCallbackStub(adapter);
    if (uidStub != nullptr) {
        uidStub->nativeCall_ = true;
        uidStub->callerUid_ = EdmConstants::DEFAULT_USER_ID;
        FuzzCallbackRequest(*uidStub, device, data, size, pos);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t pos = 0;
    EventSubscriptionManager &manager = EventSubscriptionManager::GetInstance();
    UsbDeviceControlEventAdapter adapter(manager);
    USB::UsbDevice *device = ParseUsbDevice(data, size);
    FuzzAdapter(adapter);
    FuzzStubVariants(adapter, device, data, size, pos);
    if (device != nullptr) {
        delete device;
    }
    return 0;
}
} // namespace EDM
} // namespace OHOS
