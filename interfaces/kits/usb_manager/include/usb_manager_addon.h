/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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

#ifndef INTERFACES_KITS_USB_MANAGER_INCLUDE_USB_MANAGER_ADDON_H
#define INTERFACES_KITS_USB_MANAGER_INCLUDE_USB_MANAGER_ADDON_H

#include "edm_constants.h"
#include "external_storage_device_info.h"
#include "func_code.h"
#include "usb_device_info.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"
#include "napi_edm_adapter.h"
#include "napi_edm_common.h"
#include "napi_edm_error.h"
#include "napi_edm_adapter.h"
#include "odd_burn_usb_device.h"
#include "usb_device_id.h"
#ifdef USB_EDM_ENABLE
#include "usb_interface_type.h"
#endif
#include "want.h"

namespace OHOS {
namespace EDM {
struct AsyncSetUsbPolicyCallbackInfo : AsyncCallbackInfo {
    OHOS::AppExecFwk::ElementName elementName;
    int32_t policy;
};

constexpr int32_t USB_POLICY[] = {
    EdmConstants::STORAGE_USB_POLICY_READ_WRITE,
    EdmConstants::STORAGE_USB_POLICY_READ_ONLY,
    EdmConstants::STORAGE_USB_POLICY_DISABLED
};

constexpr int32_t DESCRIPTOR[] = {
    EdmConstants::USB_INTERFACE_DESCRIPTOR,
    EdmConstants::USB_DEVICE_DESCRIPTOR
};

class UsbManagerAddon {
public:
    static napi_value Init(napi_env env, napi_value exports);

private:
    static napi_value DefineUsbManagerProperties(napi_env env, napi_value exports, napi_value policyValue,
        napi_value descriptorValue, napi_value mountPolicyValue);
    static napi_value SetUsbPolicy(napi_env env, napi_callback_info info);
    static void CreateUsbPolicyEnum(napi_env env, napi_value value);
    static void NativeSetUsbPolicy(napi_env env, void *data);
    static napi_value DisableUsb(napi_env env, napi_callback_info info);
    static napi_value IsUsbDisabled(napi_env env, napi_callback_info info);
    static napi_value AddAllowedUsbDevices(napi_env env, napi_callback_info info);
    static napi_value RemoveAllowedUsbDevices(napi_env env, napi_callback_info info);
    static napi_value AddOrRemoveAllowedUsbDevices(napi_env env, napi_callback_info info, bool isAdd);
    static bool ParseUsbDevicesArray(napi_env env, std::vector<UsbDeviceId> &usbDeviceIds, napi_value object);
    static bool GetUsbDeviceIdFromNAPI(napi_env env, napi_value value, UsbDeviceId &usbDeviceId);
    static napi_value GetAllowedUsbDevices(napi_env env, napi_callback_info info);
    static napi_value UsbDeviceIdToJsObj(napi_env env, const UsbDeviceId &usbDeviceId);
    static napi_value SetUsbStorageDeviceAccessPolicy(napi_env env, napi_callback_info info);
    static napi_value GetUsbStorageDeviceAccessPolicy(napi_env env, napi_callback_info info);
    static napi_value GetUsbSerialNumber(napi_env env, napi_callback_info info);

    static napi_value SetExternalStorageInterceptEnable(napi_env env, napi_callback_info info);
    static napi_value IsExternalStorageInterceptEnable(napi_env env, napi_callback_info info);
    static napi_value SetUsbInterceptEnable(napi_env env, napi_callback_info info);
    static napi_value IsUsbInterceptEnable(napi_env env, napi_callback_info info);
    static napi_value GetUsbDeviceInfos(napi_env env, napi_callback_info info);
    static napi_value SetUsbDeviceStates(napi_env env, napi_callback_info info);
    static bool ParseJsNumberToInt32(napi_env env, napi_value value, int32_t &out);
    static bool GetRequiredObjectIntProperty(napi_env env, napi_value object, const char *field, int32_t &out);
    static bool GetOptionalObjectIntProperty(napi_env env, napi_value object, const char *field, int32_t &out,
        bool &present);
    static bool GetUsbDeviceConfigInfoFromNAPI(napi_env env, napi_value value, USBDeviceConfigInfo &config);
    static napi_value UsbDeviceInfoToJsObj(napi_env env, const UsbDeviceInfo &deviceInfo);
    static napi_value UsbConfigurationInfoToJsObj(napi_env env, const USBConfigurationInfo &config);
    static napi_value UsbInterfaceInfoToJsObj(napi_env env, const USBInterfaceInfo &iface);
    static napi_value SetExternalStorageDeviceMountPolicy(napi_env env, napi_callback_info info);
    static void CreateMountPolicyEnum(napi_env env, napi_value value);
    static napi_value GetExternalStorageDeviceInfos(napi_env env, napi_callback_info info);
    static napi_value ExternalStorageDeviceInfoToJsObj(napi_env env, const ExternalStorageDeviceInfo &deviceInfo);

    static void CreateDescriptorEnum(napi_env env, napi_value value);
    static napi_value AddDisallowedUsbDevices(napi_env env, napi_callback_info info);
    static napi_value RemoveDisallowedUsbDevices(napi_env env, napi_callback_info info);
    static napi_value AddOrRemoveDisallowedUsbDevices(napi_env env, napi_callback_info info, bool isAdd,
        bool notPermissive);
    static napi_value GetDisallowedUsbDevices(napi_env env, napi_callback_info info);
    static napi_value AddDisallowedPermissiveUsbDevices(napi_env env, napi_callback_info info);
    static napi_value RemoveDisallowedPermissiveUsbDevices(napi_env env, napi_callback_info info);
    static napi_value GetDisallowedPermissiveUsbDevices(napi_env env, napi_callback_info info);
    static napi_value GetDisallowedUsbDevicesCore(napi_env env, napi_callback_info info, bool notPermissive);
    static napi_value AddAllowedOpticalDiscDriveBurnUsbDevices(napi_env env, napi_callback_info info);
    static napi_value RemoveAllowedOpticalDiscDriveBurnUsbDevices(napi_env env, napi_callback_info info);
    static napi_value AddOrRemoveAllowedOddBurnUsbDevices(napi_env env, napi_callback_info info, bool isAdd);
    static void NativeAddAllowedOddBurnUsbDevices(napi_env env, void *data);
    static void NativeRemoveAllowedOddBurnUsbDevices(napi_env env, void *data);
    static napi_value GetAllowedOpticalDiscDriveBurnUsbDevices(napi_env env, napi_callback_info info);
    static void NativeGetAllowedOddBurnUsbDevices(napi_env env, void *data);
    static void NativeGetAllowedOddBurnUsbDevicesComplete(napi_env env, napi_status status, void *data);
    static napi_value AddAllowedOpticalDiscDriveBurnUsbDevicesForAccount(napi_env env, napi_callback_info info);
    static napi_value RemoveAllowedOpticalDiscDriveBurnUsbDevicesForAccount(napi_env env, napi_callback_info info);
    static napi_value AddOrRemoveAllowedOddBurnUsbDevicesForAccount(napi_env env, napi_callback_info info,
        FuncOperateType operateType);
    static void NativeAddAllowedOddBurnUsbDevicesForAccount(napi_env env, void *data);
    static void NativeRemoveAllowedOddBurnUsbDevicesForAccount(napi_env env, void *data);
#ifdef FEATURE_PC_ONLY
    // ForAccount convert only packs parcel; empty/oversize checks run after SA permission in plugin.
    static OHOS::ErrCode ConvertOddBurnUsbDevicesForAccount2Data(napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign);
#endif
    static napi_value GetAllowedOpticalDiscDriveBurnUsbDevicesForAccount(napi_env env, napi_callback_info info);
    static void NativeGetAllowedOddBurnUsbDevicesForAccount(napi_env env, void *data);
    static void NativeGetAllowedOddBurnUsbDevicesForAccountComplete(napi_env env, napi_status status, void *data);
    static int32_t ParseOddBurnUsbDevicesArray(napi_env env, std::vector<OddBurnUsbDevice> &usbDevices,
        napi_value object);
    static bool GetOddBurnUsbDeviceFromNAPI(napi_env env, napi_value value, OddBurnUsbDevice &usbDevice);
    static napi_value OddBurnUsbDeviceToJsObj(napi_env env, const OddBurnUsbDevice &usbDevice);
#ifdef USB_EDM_ENABLE
    static int32_t ParseUsbDeviceTypesArray(napi_env env, std::vector<USB::UsbDeviceType> &usbDeviceTypes,
        napi_value object, bool notPermissive);
    static bool GetUsbDeviceTypeFromNAPI(napi_env env, napi_value value, USB::UsbDeviceType &usbDeviceType,
        bool notPermissive);
    static napi_value UsbDeviceTypeToJsObj(napi_env env, const USB::UsbDeviceType &usbDeviceType);
#endif
};
} // namespace EDM
} // namespace OHOS

#endif // INTERFACES_KITS_USB_MANAGER_INCLUDE_USB_MANAGER_ADDON_H
