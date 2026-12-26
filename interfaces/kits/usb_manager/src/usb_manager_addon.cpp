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
#include "usb_manager_addon.h"

#include "array_odd_burn_usb_device_serializer.h"
#include "edm_log.h"
#include "external_storage_device_info.h"
#include "mount_policy.h"
#include "usb_manager_proxy.h"

#include "napi_edm_adapter.h"

using namespace OHOS::EDM;

napi_value UsbManagerAddon::Init(napi_env env, napi_value exports)
{
    napi_value policyValue = nullptr;
    NAPI_CALL(env, napi_create_object(env, &policyValue));
    CreateUsbPolicyEnum(env, policyValue);

    napi_value descriptorValue = nullptr;
    NAPI_CALL(env, napi_create_object(env, &descriptorValue));
    CreateDescriptorEnum(env, descriptorValue);

    napi_value mountPolicyValue = nullptr;
    NAPI_CALL(env, napi_create_object(env, &mountPolicyValue));
    CreateMountPolicyEnum(env, mountPolicyValue);
    return DefineUsbManagerProperties(env, exports, policyValue, descriptorValue, mountPolicyValue);
}

napi_value UsbManagerAddon::DefineUsbManagerProperties(napi_env env, napi_value exports, napi_value policyValue,
    napi_value descriptorValue, napi_value mountPolicyValue)
{
    napi_property_descriptor property[] = {
        DECLARE_NAPI_PROPERTY("UsbPolicy", policyValue),
        DECLARE_NAPI_PROPERTY("Descriptor", descriptorValue),
        DECLARE_NAPI_PROPERTY("MountPolicy", mountPolicyValue),
        DECLARE_NAPI_FUNCTION("setUsbPolicy", SetUsbPolicy),
        DECLARE_NAPI_FUNCTION("disableUsb", DisableUsb),
        DECLARE_NAPI_FUNCTION("isUsbDisabled", IsUsbDisabled),
        DECLARE_NAPI_FUNCTION("addAllowedUsbDevices", AddAllowedUsbDevices),
        DECLARE_NAPI_FUNCTION("removeAllowedUsbDevices", RemoveAllowedUsbDevices),
        DECLARE_NAPI_FUNCTION("getAllowedUsbDevices", GetAllowedUsbDevices),
        DECLARE_NAPI_FUNCTION("setUsbStorageDeviceAccessPolicy", SetUsbStorageDeviceAccessPolicy),
        DECLARE_NAPI_FUNCTION("getUsbStorageDeviceAccessPolicy", GetUsbStorageDeviceAccessPolicy),
        DECLARE_NAPI_FUNCTION("getUsbSerialNumber", GetUsbSerialNumber),
        DECLARE_NAPI_FUNCTION("addDisallowedUsbDevices", AddDisallowedUsbDevices),
        DECLARE_NAPI_FUNCTION("removeDisallowedUsbDevices", RemoveDisallowedUsbDevices),
        DECLARE_NAPI_FUNCTION("getDisallowedUsbDevices", GetDisallowedUsbDevices),
        DECLARE_NAPI_FUNCTION("addDisallowedPermissiveUsbDevices", AddDisallowedPermissiveUsbDevices),
        DECLARE_NAPI_FUNCTION("removeDisallowedPermissiveUsbDevices", RemoveDisallowedPermissiveUsbDevices),
        DECLARE_NAPI_FUNCTION("getDisallowedPermissiveUsbDevices", GetDisallowedPermissiveUsbDevices),
        DECLARE_NAPI_FUNCTION("addAllowedOpticalDiscDriveBurnUsbDevices", AddAllowedOpticalDiscDriveBurnUsbDevices),
        DECLARE_NAPI_FUNCTION("removeAllowedOpticalDiscDriveBurnUsbDevices",
            RemoveAllowedOpticalDiscDriveBurnUsbDevices),
        DECLARE_NAPI_FUNCTION("getAllowedOpticalDiscDriveBurnUsbDevices", GetAllowedOpticalDiscDriveBurnUsbDevices),
        DECLARE_NAPI_FUNCTION("addAllowedOpticalDiscDriveBurnUsbDevicesForAccount",
            AddAllowedOpticalDiscDriveBurnUsbDevicesForAccount),
        DECLARE_NAPI_FUNCTION("removeAllowedOpticalDiscDriveBurnUsbDevicesForAccount",
            RemoveAllowedOpticalDiscDriveBurnUsbDevicesForAccount),
        DECLARE_NAPI_FUNCTION("getAllowedOpticalDiscDriveBurnUsbDevicesForAccount",
            GetAllowedOpticalDiscDriveBurnUsbDevicesForAccount),
        DECLARE_NAPI_FUNCTION("setExternalStorageInterceptEnable", SetExternalStorageInterceptEnable),
        DECLARE_NAPI_FUNCTION("isExternalStorageInterceptEnable", IsExternalStorageInterceptEnable),
        DECLARE_NAPI_FUNCTION("setExternalStorageDeviceMountPolicy", SetExternalStorageDeviceMountPolicy),
        DECLARE_NAPI_FUNCTION("getExternalStorageDeviceInfos", GetExternalStorageDeviceInfos),
        DECLARE_NAPI_FUNCTION("setUsbInterceptEnable", SetUsbInterceptEnable),
        DECLARE_NAPI_FUNCTION("isUsbInterceptEnable", IsUsbInterceptEnable),
        DECLARE_NAPI_FUNCTION("getUsbDeviceInfos", GetUsbDeviceInfos),
        DECLARE_NAPI_FUNCTION("setUsbDeviceStates", SetUsbDeviceStates),
    };
    NAPI_CALL(env, napi_define_properties(env, exports, sizeof(property) / sizeof(property[0]), property));
    return exports;
}

void UsbManagerAddon::CreateUsbPolicyEnum(napi_env env, napi_value value)
{
    napi_value readWrite;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, EdmConstants::STORAGE_USB_POLICY_READ_WRITE, &readWrite));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "READ_WRITE", readWrite));

    napi_value readOnly;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, EdmConstants::STORAGE_USB_POLICY_READ_ONLY, &readOnly));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "READ_ONLY", readOnly));

    napi_value disabled;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, EdmConstants::STORAGE_USB_POLICY_DISABLED, &disabled));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "DISABLED", disabled));
}

void UsbManagerAddon::CreateDescriptorEnum(napi_env env, napi_value value)
{
    napi_value interfaceDescriptor;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, EdmConstants::USB_INTERFACE_DESCRIPTOR, &interfaceDescriptor));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "INTERFACE", interfaceDescriptor));

    napi_value deviceDescriptor;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, EdmConstants::USB_DEVICE_DESCRIPTOR, &deviceDescriptor));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "DEVICE", deviceDescriptor));
}

void UsbManagerAddon::CreateMountPolicyEnum(napi_env env, napi_value value)
{
    napi_value mountReadWrite;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(MountPolicy::MOUNT_READ_WRITE),
        &mountReadWrite));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "MOUNT_READ_WRITE", mountReadWrite));

    napi_value mountReadOnly;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(MountPolicy::MOUNT_READ_ONLY),
        &mountReadOnly));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "MOUNT_READ_ONLY", mountReadOnly));

    napi_value unmount;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(MountPolicy::UNMOUNT), &unmount));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "UNMOUNT", unmount));
}

napi_value UsbManagerAddon::SetExternalStorageInterceptEnable(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::SetExternalStorageInterceptEnable called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setExternalStorageInterceptEnable";
    addonMethodSign.argsType = {EdmAddonCommonType::BOOLEAN};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, addonMethodSign.errcodeType));
        return nullptr;
    }
    int32_t ret = usbManagerProxy->SetExternalStorageInterceptEnable(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, addonMethodSign.errcodeType));
    }
    return nullptr;
}

napi_value UsbManagerAddon::IsExternalStorageInterceptEnable(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::IsExternalStorageInterceptEnable called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "isExternalStorageInterceptEnable";
    addonMethodSign.argsType = {EdmAddonCommonType::QUERY_POLICY};
    addonMethodSign.defaultArgSize = 1;
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, addonMethodSign.errcodeType));
        return nullptr;
    }
    bool isEnabled = false;
    int32_t ret = usbManagerProxy->IsExternalStorageInterceptEnable(adapterAddonData.data, isEnabled);
    EDMLOGI("UsbManagerAddon::IsExternalStorageInterceptEnable return: %{public}d", isEnabled);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, addonMethodSign.errcodeType));
        return nullptr;
    }
    result = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, isEnabled, &result));
    return result;
}

napi_value UsbManagerAddon::SetUsbInterceptEnable(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::SetUsbInterceptEnable called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setUsbInterceptEnable";
    addonMethodSign.argsType = {EdmAddonCommonType::BOOLEAN};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, ErrcodeType::NUMBER));
        return nullptr;
    }
    int32_t ret = usbManagerProxy->SetUsbInterceptEnable(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
    }
    return nullptr;
}

napi_value UsbManagerAddon::IsUsbInterceptEnable(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::IsUsbInterceptEnable called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "isUsbInterceptEnable";
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, ErrcodeType::NUMBER));
        return nullptr;
    }
    bool isEnabled = false;
    int32_t ret = usbManagerProxy->IsUsbInterceptEnable(adapterAddonData.data, isEnabled);
    EDMLOGI("UsbManagerAddon::IsUsbInterceptEnable return: %{public}d", isEnabled);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        return nullptr;
    }
    result = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, isEnabled, &result));
    return result;
}

napi_value UsbManagerAddon::GetUsbDeviceInfos(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::GetUsbDeviceInfos called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getUsbDeviceInfos";
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, ErrcodeType::NUMBER));
        return nullptr;
    }
    std::vector<UsbDeviceInfo> deviceInfos;
    int32_t ret = usbManagerProxy->GetUsbDeviceInfos(adapterAddonData.data, deviceInfos);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        return nullptr;
    }
    napi_value jsList = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, deviceInfos.size(), &jsList));
    for (size_t i = 0; i < deviceInfos.size(); i++) {
        napi_value item = UsbDeviceInfoToJsObj(env, deviceInfos[i]);
        NAPI_CALL(env, napi_set_element(env, jsList, i, item));
    }
    return jsList;
}

napi_value UsbManagerAddon::SetUsbDeviceStates(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::SetUsbDeviceStates called");
    auto convertConfig2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        if (!MatchValueType(env, argv, napi_object)) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        USBDeviceConfigInfo config;
        if (!UsbManagerAddon::GetUsbDeviceConfigInfoFromNAPI(env, argv, config)) {
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
        if (!config.Marshalling(data)) {
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
        return ERR_OK;
    };
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setUsbDeviceStates";
    addonMethodSign.argsType = {EdmAddonCommonType::CUSTOM, EdmAddonCommonType::BOOLEAN};
    addonMethodSign.argsConvert = {convertConfig2Data, nullptr};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, ErrcodeType::NUMBER));
        return nullptr;
    }
    int32_t ret = usbManagerProxy->SetUsbDeviceStates(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
    }
    return nullptr;
}

bool UsbManagerAddon::ParseJsNumberToInt32(napi_env env, napi_value value, int32_t &out)
{
    napi_valuetype valueType = napi_undefined;
    if (napi_typeof(env, value, &valueType) != napi_ok || valueType != napi_number) {
        return false;
    }
    if (napi_get_value_int32(env, value, &out) == napi_ok) {
        return true;
    }
    double number = 0.0;
    if (napi_get_value_double(env, value, &number) != napi_ok) {
        return false;
    }
    if (number < static_cast<double>(INT32_MIN) || number > static_cast<double>(INT32_MAX)) {
        return false;
    }
    out = static_cast<int32_t>(number);
    return true;
}

bool UsbManagerAddon::GetRequiredObjectIntProperty(napi_env env, napi_value object, const char *field, int32_t &out)
{
    bool hasProperty = false;
    if (napi_has_named_property(env, object, field, &hasProperty) != napi_ok || !hasProperty) {
        return false;
    }
    napi_value prop = nullptr;
    if (napi_get_named_property(env, object, field, &prop) != napi_ok) {
        return false;
    }
    napi_valuetype valueType = napi_undefined;
    if (napi_typeof(env, prop, &valueType) != napi_ok) {
        return false;
    }
    if (valueType == napi_undefined || valueType == napi_null) {
        return false;
    }
    if (!ParseJsNumberToInt32(env, prop, out)) {
        EDMLOGE("GetRequiredObjectIntProperty %{public}s: Wrong argument type. int32 expected.", field);
        return false;
    }
    return true;
}

bool UsbManagerAddon::GetOptionalObjectIntProperty(napi_env env, napi_value object, const char *field, int32_t &out,
    bool &present)
{
    present = false;
    bool hasProperty = false;
    if (napi_has_named_property(env, object, field, &hasProperty) != napi_ok) {
        return false;
    }
    if (!hasProperty) {
        return true;
    }
    napi_value prop = nullptr;
    if (napi_get_named_property(env, object, field, &prop) != napi_ok) {
        return false;
    }
    napi_valuetype valueType = napi_undefined;
    if (napi_typeof(env, prop, &valueType) != napi_ok) {
        return false;
    }
    if (valueType == napi_undefined || valueType == napi_null) {
        return true;
    }
    if (!ParseJsNumberToInt32(env, prop, out)) {
        EDMLOGE("GetOptionalObjectIntProperty %{public}s: Wrong argument type. int32 expected.", field);
        return false;
    }
    present = true;
    return true;
}

bool UsbManagerAddon::GetUsbDeviceConfigInfoFromNAPI(napi_env env, napi_value value, USBDeviceConfigInfo &config)
{
    if (!GetRequiredObjectIntProperty(env, value, "busNum", config.busNum) ||
        !GetRequiredObjectIntProperty(env, value, "devAddress", config.devAddress)) {
        EDMLOGE("GetUsbDeviceConfigInfoFromNAPI busNum/devAddress parse error");
        return false;
    }
    bool presentConfigId = false;
    bool presentInterfaceId = false;
    int32_t configId = 0;
    int32_t interfaceId = 0;
    if (!GetOptionalObjectIntProperty(env, value, "configId", configId, presentConfigId) ||
        !GetOptionalObjectIntProperty(env, value, "interfaceId", interfaceId, presentInterfaceId)) {
        EDMLOGE("GetUsbDeviceConfigInfoFromNAPI configId/interfaceId parse error");
        return false;
    }
    if (presentConfigId != presentInterfaceId) {
        EDMLOGE("GetUsbDeviceConfigInfoFromNAPI configId/interfaceId must appear together");
        return false;
    }
    if (presentConfigId) {
        config.configId = configId;
        config.interfaceId = interfaceId;
        config.hasConfigId = true;
        config.hasInterfaceId = true;
    }
    return true;
}

napi_value UsbManagerAddon::UsbInterfaceInfoToJsObj(napi_env env, const USBInterfaceInfo &iface)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));
    napi_value nId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, iface.id, &nId));
    NAPI_CALL(env, napi_set_named_property(env, value, "id", nId));
    napi_value nProtocol = nullptr;
    NAPI_CALL(env, napi_create_int32(env, iface.protocol, &nProtocol));
    NAPI_CALL(env, napi_set_named_property(env, value, "protocol", nProtocol));
    napi_value nClazz = nullptr;
    NAPI_CALL(env, napi_create_int32(env, iface.clazz, &nClazz));
    NAPI_CALL(env, napi_set_named_property(env, value, "clazz", nClazz));
    napi_value nSubClass = nullptr;
    NAPI_CALL(env, napi_create_int32(env, iface.subClass, &nSubClass));
    NAPI_CALL(env, napi_set_named_property(env, value, "subClass", nSubClass));
    napi_value nName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, iface.name.c_str(), NAPI_AUTO_LENGTH, &nName));
    NAPI_CALL(env, napi_set_named_property(env, value, "name", nName));
    napi_value nStates = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, iface.isMount, &nStates));
    NAPI_CALL(env, napi_set_named_property(env, value, "isMount", nStates));
    return value;
}

napi_value UsbManagerAddon::UsbConfigurationInfoToJsObj(napi_env env, const USBConfigurationInfo &config)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));
    napi_value nId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, config.id, &nId));
    NAPI_CALL(env, napi_set_named_property(env, value, "id", nId));
    napi_value nName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, config.name.c_str(), NAPI_AUTO_LENGTH, &nName));
    NAPI_CALL(env, napi_set_named_property(env, value, "name", nName));
    napi_value nStates = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, config.isMount, &nStates));
    NAPI_CALL(env, napi_set_named_property(env, value, "isMount", nStates));
    napi_value jsIfaces = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, config.interfaces.size(), &jsIfaces));
    for (size_t i = 0; i < config.interfaces.size(); i++) {
        napi_value item = UsbInterfaceInfoToJsObj(env, config.interfaces[i]);
        NAPI_CALL(env, napi_set_element(env, jsIfaces, i, item));
    }
    NAPI_CALL(env, napi_set_named_property(env, value, "interfaces", jsIfaces));
    return value;
}

napi_value UsbManagerAddon::UsbDeviceInfoToJsObj(napi_env env, const UsbDeviceInfo &deviceInfo)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));
    auto setInt = [&](const char *key, int32_t v) {
        napi_value n = nullptr;
        napi_create_int32(env, v, &n);
        napi_set_named_property(env, value, key, n);
    };
    auto setStr = [&](const char *key, const std::string &v) {
        napi_value n = nullptr;
        napi_create_string_utf8(env, v.c_str(), NAPI_AUTO_LENGTH, &n);
        napi_set_named_property(env, value, key, n);
    };
    setInt("busNum", deviceInfo.busNum);
    setInt("devAddress", deviceInfo.devAddress);
    setStr("serial", deviceInfo.serial);
    setStr("name", deviceInfo.name);
    setStr("manufacturerName", deviceInfo.manufacturerName);
    setStr("productName", deviceInfo.productName);
    setStr("version", deviceInfo.version);
    setInt("vendorId", deviceInfo.vendorId);
    setInt("productId", deviceInfo.productId);
    setInt("clazz", deviceInfo.clazz);
    setInt("subClass", deviceInfo.subClass);
    setInt("protocol", deviceInfo.protocol);
    napi_value nStates = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, deviceInfo.isMount, &nStates));
    NAPI_CALL(env, napi_set_named_property(env, value, "isMount", nStates));
    napi_value jsConfigs = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, deviceInfo.configs.size(), &jsConfigs));
    for (size_t i = 0; i < deviceInfo.configs.size(); i++) {
        napi_value item = UsbConfigurationInfoToJsObj(env, deviceInfo.configs[i]);
        NAPI_CALL(env, napi_set_element(env, jsConfigs, i, item));
    }
    NAPI_CALL(env, napi_set_named_property(env, value, "configs", jsConfigs));
    return value;
}

napi_value UsbManagerAddon::SetExternalStorageDeviceMountPolicy(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::SetExternalStorageDeviceMountPolicy called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setExternalStorageDeviceMountPolicy";
    addonMethodSign.argsType = {EdmAddonCommonType::STRING, EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, addonMethodSign.errcodeType));
        return nullptr;
    }
    int32_t ret = usbManagerProxy->SetExternalStorageDeviceMountPolicy(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, addonMethodSign.errcodeType));
    }
    return nullptr;
}

napi_value UsbManagerAddon::GetExternalStorageDeviceInfos(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::GetExternalStorageDeviceInfos called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getExternalStorageDeviceInfos";
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, addonMethodSign.errcodeType));
        return nullptr;
    }
    std::vector<ExternalStorageDeviceInfo> deviceInfos;
    int32_t ret = usbManagerProxy->GetExternalStorageDeviceInfos(adapterAddonData.data, deviceInfos);
    EDMLOGI("UsbManagerAddon::GetExternalStorageDeviceInfos return size: %{public}zu", deviceInfos.size());
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, addonMethodSign.errcodeType));
        return nullptr;
    }
    napi_value jsList = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, deviceInfos.size(), &jsList));
    for (size_t i = 0; i < deviceInfos.size(); i++) {
        napi_value item = ExternalStorageDeviceInfoToJsObj(env, deviceInfos[i]);
        NAPI_CALL(env, napi_set_element(env, jsList, i, item));
    }
    return jsList;
}

napi_value UsbManagerAddon::ExternalStorageDeviceInfoToJsObj(napi_env env,
    const ExternalStorageDeviceInfo &deviceInfo)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));

    napi_value nType = nullptr;
    NAPI_CALL(env, napi_create_int32(env, deviceInfo.type, &nType));
    NAPI_CALL(env, napi_set_named_property(env, value, "type", nType));

    napi_value nDevicePath = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, deviceInfo.devicePath.c_str(), NAPI_AUTO_LENGTH, &nDevicePath));
    NAPI_CALL(env, napi_set_named_property(env, value, "devicePath", nDevicePath));

    napi_value nVolumeId = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, deviceInfo.volumeId.c_str(), NAPI_AUTO_LENGTH, &nVolumeId));
    NAPI_CALL(env, napi_set_named_property(env, value, "volumeId", nVolumeId));

    napi_value nMountStatus = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, deviceInfo.mountStatus, &nMountStatus));
    NAPI_CALL(env, napi_set_named_property(env, value, "mountStatus", nMountStatus));

    napi_value nVendorId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, deviceInfo.vendorId, &nVendorId));
    NAPI_CALL(env, napi_set_named_property(env, value, "vendorId", nVendorId));

    napi_value nProductId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, deviceInfo.productId, &nProductId));
    NAPI_CALL(env, napi_set_named_property(env, value, "productId", nProductId));

    napi_value nSerial = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, deviceInfo.serial.c_str(), NAPI_AUTO_LENGTH, &nSerial));
    NAPI_CALL(env, napi_set_named_property(env, value, "serial", nSerial));

    return value;
}

napi_value UsbManagerAddon::SetUsbPolicy(napi_env env, napi_callback_info info)
{
    auto convertpolicy2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        bool usbPolicy = MatchValueType(env, argv, napi_number);
        if (!usbPolicy) {
            EDMLOGE("type usbPolicy error");
            return EdmReturnErrCode::PARAM_ERROR;
        }
        int32_t policy = EdmConstants::STORAGE_USB_POLICY_DISABLED;
        if (!ParseInt(env, policy, argv)) {
            EDMLOGE("policy param error");
            return EdmReturnErrCode::PARAM_ERROR;
        }
        const int32_t readOnly = 1;
        const int32_t readWrite = 0;
        switch (policy) {
            case EdmConstants::STORAGE_USB_POLICY_READ_WRITE:
                data.WriteInt32(readWrite);
                break;
            case EdmConstants::STORAGE_USB_POLICY_READ_ONLY:
                data.WriteInt32(readOnly);
                break;
            default:
                return EdmReturnErrCode::PARAM_ERROR;
        }
        return ERR_OK;
    };
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setUsbPolicy";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::CUSTOM};
    addonMethodSign.argsConvert = {nullptr, convertpolicy2Data};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    return AddonMethodAdapter(env, info, addonMethodSign, NativeSetUsbPolicy, NativeVoidCallbackComplete);
}

void UsbManagerAddon::NativeSetUsbPolicy(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeSetUsbPolicy called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret =
                UsbManagerProxy::GetUsbManagerProxy()->SetUsbReadOnly(asyncCallbackInfo->data);
}

napi_value UsbManagerAddon::DisableUsb(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "disableUsb";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::BOOLEAN};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.apiVersionTag = EdmConstants::PERMISSION_TAG_VERSION_11;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        return nullptr;
    }
    int32_t ret = usbManagerProxy->DisableUsb(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
    }
    return nullptr;
}

napi_value UsbManagerAddon::IsUsbDisabled(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "isUsbDisabled";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT_NULL};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.apiVersionTag = EdmConstants::PERMISSION_TAG_VERSION_11;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    bool isDisabled = false;
    int32_t ret = ERR_OK;
    ret = UsbManagerProxy::GetUsbManagerProxy()->IsUsbDisabled(adapterAddonData.data, isDisabled);
    EDMLOGI("UsbManagerAddon::IsUsbDisabled return: %{public}d", isDisabled);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        return nullptr;
    }
    result = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, isDisabled, &result));
    return result;
}

napi_value UsbManagerAddon::AddAllowedUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::AddAllowedUsbDevices called");
    return AddOrRemoveAllowedUsbDevices(env, info, true);
}

napi_value UsbManagerAddon::RemoveAllowedUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::RemoveAllowedUsbDevices called");
    return AddOrRemoveAllowedUsbDevices(env, info, false);
}

napi_value UsbManagerAddon::AddOrRemoveAllowedUsbDevices(napi_env env, napi_callback_info info, bool isAdd)
{
    auto convertUsbDeviceIds2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
            std::vector<UsbDeviceId> usbDeviceIds;
            if (!ParseUsbDevicesArray(env, usbDeviceIds, argv)) {
                EDMLOGE("parameter type parse error");
                return EdmReturnErrCode::PARAM_ERROR;
            }
            data.WriteUint32(usbDeviceIds.size());
            for (const auto &usbDeviceId : usbDeviceIds) {
                if (!usbDeviceId.Marshalling(data)) {
                    EDMLOGE("UsbManagerProxy AddAllowedUsbDevices: write parcel failed!");
                    return EdmReturnErrCode::PARAM_ERROR;
                }
            }
            return ERR_OK;
    };
    AddonMethodSign addonMethodSign;
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::CUSTOM};
    addonMethodSign.argsConvert = {nullptr, convertUsbDeviceIds2Data};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.name = (isAdd ? "addAllowedUsbDevices" : "removeAllowedUsbDevices");
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        return nullptr;
    }
    int32_t ret = ERR_OK;
    if (isAdd) {
        ret = usbManagerProxy->AddAllowedUsbDevices(adapterAddonData.data);
    } else {
        ret = usbManagerProxy->RemoveAllowedUsbDevices(adapterAddonData.data);
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
    }
    return nullptr;
}

bool UsbManagerAddon::ParseUsbDevicesArray(napi_env env, std::vector<UsbDeviceId> &usbDeviceIds, napi_value object)
{
    bool isArray = false;
    napi_is_array(env, object, &isArray);
    if (!isArray) {
        return false;
    }
    uint32_t arrayLength = 0;
    napi_get_array_length(env, object, &arrayLength);
    for (uint32_t i = 0; i < arrayLength; i++) {
        napi_value value = nullptr;
        napi_get_element(env, object, i, &value);
        napi_valuetype valueType = napi_undefined;
        napi_typeof(env, value, &valueType);
        if (valueType != napi_object) {
            usbDeviceIds.clear();
            return false;
        }
        UsbDeviceId usbDeviceId;
        if (!GetUsbDeviceIdFromNAPI(env, value, usbDeviceId)) {
            usbDeviceIds.clear();
            return false;
        }
        usbDeviceIds.push_back(usbDeviceId);
    }
    return true;
}

bool UsbManagerAddon::GetUsbDeviceIdFromNAPI(napi_env env, napi_value value, UsbDeviceId &usbDeviceId)
{
    int32_t vendorId = 0;
    if (!JsObjectToInt(env, value, "vendorId", true, vendorId)) {
        EDMLOGE("Add/RemoveAllowedUsbDevices vendorId parse error!");
        return false;
    }
    int32_t productId = 0;
    if (!JsObjectToInt(env, value, "productId", true, productId)) {
        EDMLOGE("Add/RemoveAllowedUsbDevices productId parse error!");
        return false;
    }
    usbDeviceId.SetVendorId(vendorId);
    usbDeviceId.SetProductId(productId);
    EDMLOGD("GetUsbDeviceIdFromNAPI vendorId: %{public}d, productId: %{public}d", vendorId, productId);
    return true;
}

napi_value UsbManagerAddon::GetAllowedUsbDevices(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getAllowedUsbDevices";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT_NULL};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        return nullptr;
    }
    std::vector<UsbDeviceId> usbDeviceIds;
    int32_t ret = usbManagerProxy->GetAllowedUsbDevices(adapterAddonData.data, usbDeviceIds);
    EDMLOGI("UsbManagerAddon::GetAllowedUsbDevices usbDeviceIds return size: %{public}zu", usbDeviceIds.size());
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        return nullptr;
    }
    napi_value jsList = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, usbDeviceIds.size(), &jsList));
    for (size_t i = 0; i < usbDeviceIds.size(); i++) {
        napi_value item = UsbDeviceIdToJsObj(env, usbDeviceIds[i]);
        NAPI_CALL(env, napi_set_element(env, jsList, i, item));
    }
    return jsList;
}

napi_value UsbManagerAddon::UsbDeviceIdToJsObj(napi_env env, const UsbDeviceId &usbDeviceId)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));

    napi_value vendorId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, usbDeviceId.GetVendorId(), &vendorId));
    NAPI_CALL(env, napi_set_named_property(env, value, "vendorId", vendorId));

    napi_value productId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, usbDeviceId.GetProductId(), &productId));
    NAPI_CALL(env, napi_set_named_property(env, value, "productId", productId));

    return value;
}

napi_value UsbManagerAddon::SetUsbStorageDeviceAccessPolicy(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setUsbStorageDeviceAccessPolicy";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        return nullptr;
    }
    int32_t ret = usbManagerProxy->SetUsbStorageDeviceAccessPolicy(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
    }
    return nullptr;
}

napi_value UsbManagerAddon::GetUsbStorageDeviceAccessPolicy(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getUsbStorageDeviceAccessPolicy";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT_NULL};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    int32_t usbPolicy = EdmConstants::STORAGE_USB_POLICY_READ_WRITE;
    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        return nullptr;
    }
    int32_t ret = usbManagerProxy->GetUsbStorageDeviceAccessPolicy(adapterAddonData.data, usbPolicy);
    EDMLOGI("UsbManagerAddon::GetUsbStorageDeviceAccessPolicy return: %{public}d", usbPolicy);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        return nullptr;
    }
    result = nullptr;
    NAPI_CALL(env, napi_create_int32(env, usbPolicy, &result));
    return result;
}

napi_value UsbManagerAddon::AddDisallowedUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::AddDisallowedUsbDevices called");
    return AddOrRemoveDisallowedUsbDevices(env, info, true, true);
}

napi_value UsbManagerAddon::RemoveDisallowedUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::RemoveDisallowedUsbDevices called");
    return AddOrRemoveDisallowedUsbDevices(env, info, false, true);
}

napi_value UsbManagerAddon::AddDisallowedPermissiveUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::AddDisallowedPermissiveUsbDevices called");
    return AddOrRemoveDisallowedUsbDevices(env, info, true, false);
}

napi_value UsbManagerAddon::RemoveDisallowedPermissiveUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::RemoveDisallowedPermissiveUsbDevices called");
    return AddOrRemoveDisallowedUsbDevices(env, info, false, false);
}

napi_value UsbManagerAddon::AddOrRemoveDisallowedUsbDevices(napi_env env, napi_callback_info info, bool isAdd,
    bool notPermissive)
{
    auto convertUsbDeviceType2Data = [notPermissive](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
            std::vector<USB::UsbDeviceType> usbDeviceTypes;
            int32_t ans = ParseUsbDeviceTypesArray(env, usbDeviceTypes, argv, notPermissive);
            if (FAILED(ans)) { // LCOV_EXCL_BR_LINE
                EDMLOGE("parameter type parse error");
                if (notPermissive && ans == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED) {
                    ans = EdmReturnErrCode::PARAM_ERROR;
                }
                return ans;
            }
            auto size = usbDeviceTypes.size();
            if (size > (notPermissive ? EdmConstants::DISALLOWED_USB_DEVICES_TYPES_MAX_SIZE :
            EdmConstants::DISALLOWED_PERMISSIVE_USB_DEVICES_TYPES_MAX_SIZE)) {
                EDMLOGE("UsbManagerProxy:AddOrRemoveDisallowedUsbDevices size=[%{public}zu] is too large", size);
                return notPermissive ? EdmReturnErrCode::PARAM_ERROR : EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
            }
            data.WriteUint32(size);
            for (const auto &usbDeviceType : usbDeviceTypes) {
                if (!usbDeviceType.Marshalling(data)) {
                    EDMLOGE("UsbManagerProxy AddOrRemoveDisallowedUsbDevices: write parcel failed!");
                    return EdmReturnErrCode::PARAM_ERROR;
                }
            }
            return ERR_OK;
    };
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = (isAdd ? "addDisallowedUsbDevices" : "removeDisallowedUsbDevices");
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::CUSTOM};
    addonMethodSign.argsConvert = {nullptr, convertUsbDeviceType2Data};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = notPermissive ? ErrcodeType::STRING : ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        return nullptr;
    }
    int32_t ret = usbManagerProxy->AddOrRemoveDisallowedUsbDevices(adapterAddonData.data, isAdd, notPermissive);
    if (FAILED(ret)) {
        if (notPermissive && ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED) {
            ret = EdmReturnErrCode::PARAM_ERROR;
        }
        napi_throw(env, CreateError(env, ret, addonMethodSign.errcodeType));
    }
    return nullptr;
}

napi_value UsbManagerAddon::GetDisallowedUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::GetDisallowedUsbDevices called");
    return GetDisallowedUsbDevicesCore(env, info, true);
}

napi_value UsbManagerAddon::GetDisallowedPermissiveUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::GetDisallowedPermissiveUsbDevices called");
    return GetDisallowedUsbDevicesCore(env, info, false);
}

napi_value UsbManagerAddon::GetDisallowedUsbDevicesCore(napi_env env, napi_callback_info info, bool notPermissive)
{
    EDMLOGI("UsbManagerAddon::GetDisallowedUsbDevicesCore called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getDisallowedUsbDevices";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT_NULL};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = notPermissive ? ErrcodeType::STRING : ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        return nullptr;
    }
    std::vector<USB::UsbDeviceType> usbDeviceTypes;
    int32_t ret = usbManagerProxy->GetDisallowedUsbDevices(adapterAddonData.data, usbDeviceTypes, notPermissive);
    EDMLOGI("UsbManagerAddon::GetDisallowedUsbDevices usbDeviceTypes return size: %{public}zu", usbDeviceTypes.size());
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, addonMethodSign.errcodeType));
        return nullptr;
    }
    napi_value jsList = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, usbDeviceTypes.size(), &jsList));
    for (size_t i = 0; i < usbDeviceTypes.size(); i++) {
        napi_value item = UsbDeviceTypeToJsObj(env, usbDeviceTypes[i]);
        NAPI_CALL(env, napi_set_element(env, jsList, i, item));
    }
    return jsList;
}

napi_value UsbManagerAddon::AddAllowedOpticalDiscDriveBurnUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::AddAllowedOpticalDiscDriveBurnUsbDevices called");
    return AddOrRemoveAllowedOddBurnUsbDevices(env, info, true);
}

napi_value UsbManagerAddon::RemoveAllowedOpticalDiscDriveBurnUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::RemoveAllowedOpticalDiscDriveBurnUsbDevices called");
    return AddOrRemoveAllowedOddBurnUsbDevices(env, info, false);
}

napi_value UsbManagerAddon::AddOrRemoveAllowedOddBurnUsbDevices(napi_env env, napi_callback_info info, bool isAdd)
{
    auto convertUsbDevices2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
            std::vector<OddBurnUsbDevice> usbDevices;
            int32_t parseRet = ParseOddBurnUsbDevicesArray(env, usbDevices, argv);
            if (FAILED(parseRet)) {
                EDMLOGE("parameter parse error");
                return parseRet;
            }
            if (usbDevices.empty()) {
                EDMLOGE("usbDevices array is empty");
                return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
            }
            if (!ArrayOddBurnUsbDeviceSerializer::GetInstance()->WriteRawDataToParcel(data, usbDevices)) {
                EDMLOGE("WriteRawDataToParcel failed");
                return EdmReturnErrCode::EXECUTE_TIME_OUT;
            }
            return ERR_OK;
    };
    AddonMethodSign addonMethodSign;
    addonMethodSign.argsType = {EdmAddonCommonType::CUSTOM};
    addonMethodSign.argsConvert = {convertUsbDevices2Data};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    addonMethodSign.name = (isAdd ? "addAllowedOpticalDiscDriveBurnUsbDevices" :
        "removeAllowedOpticalDiscDriveBurnUsbDevices");
    if (isAdd) {
        return AddonMethodAdapterNew(env, info, addonMethodSign, NativeAddAllowedOddBurnUsbDevices,
            NativeVoidCallbackComplete);
    }
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeRemoveAllowedOddBurnUsbDevices,
        NativeVoidCallbackComplete);
}

void UsbManagerAddon::NativeAddAllowedOddBurnUsbDevices(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeAddAllowedOddBurnUsbDevices called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret =
        UsbManagerProxy::GetUsbManagerProxy()->AddAllowedOddBurnUsbDevices(asyncCallbackInfo->data);
}

void UsbManagerAddon::NativeRemoveAllowedOddBurnUsbDevices(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeRemoveAllowedOddBurnUsbDevices called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret =
        UsbManagerProxy::GetUsbManagerProxy()->RemoveAllowedOddBurnUsbDevices(asyncCallbackInfo->data);
}

napi_value UsbManagerAddon::AddAllowedOpticalDiscDriveBurnUsbDevicesForAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddAllowedOpticalDiscDriveBurnUsbDevicesForAccount called");
    return AddOrRemoveAllowedOddBurnUsbDevicesForAccount(env, info, FuncOperateType::SET);
}

napi_value UsbManagerAddon::RemoveAllowedOpticalDiscDriveBurnUsbDevicesForAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveAllowedOpticalDiscDriveBurnUsbDevicesForAccount called");
    return AddOrRemoveAllowedOddBurnUsbDevicesForAccount(env, info, FuncOperateType::REMOVE);
}

#ifdef FEATURE_PC_ONLY
OHOS::ErrCode UsbManagerAddon::ConvertOddBurnUsbDevicesForAccount2Data(napi_env env, napi_value argv,
    MessageParcel &data, const AddonMethodSign &methodSign)
{
    // Empty/oversize checks run in ForAccount plugin after SA permission check.
    bool isArray = false;
    napi_is_array(env, argv, &isArray);
    if (!isArray) {
        EDMLOGE("ConvertOddBurnUsbDevicesForAccount2Data: argv is not array");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    uint32_t arrayLength = 0;
    napi_get_array_length(env, argv, &arrayLength);
    std::vector<OddBurnUsbDevice> usbDevices;
    usbDevices.reserve(arrayLength);
    for (uint32_t i = 0; i < arrayLength; i++) {
        napi_value value = nullptr;
        napi_get_element(env, argv, i, &value);
        napi_valuetype valueType = napi_undefined;
        napi_typeof(env, value, &valueType);
        if (valueType != napi_object) {
            EDMLOGE("ConvertOddBurnUsbDevicesForAccount2Data: element is not object");
            return EdmReturnErrCode::PARAM_ERROR;
        }
        OddBurnUsbDevice usbDevice;
        if (!GetOddBurnUsbDeviceFromNAPI(env, value, usbDevice)) {
            EDMLOGE("ConvertOddBurnUsbDevicesForAccount2Data: element parse error");
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
        usbDevices.push_back(usbDevice);
    }
    if (!ArrayOddBurnUsbDeviceSerializer::GetInstance()->WriteRawDataToParcel(data, usbDevices)) {
        EDMLOGE("ConvertOddBurnUsbDevicesForAccount2Data: WriteRawDataToParcel failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}
#endif

void UsbManagerAddon::NativeAddAllowedOddBurnUsbDevicesForAccount(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeAddAllowedOddBurnUsbDevicesForAccount called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret =
        UsbManagerProxy::GetUsbManagerProxy()->AddOrRemoveAllowedOddBurnUsbDevicesForAccount(
            asyncCallbackInfo->data, FuncOperateType::SET);
}

void UsbManagerAddon::NativeRemoveAllowedOddBurnUsbDevicesForAccount(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeRemoveAllowedOddBurnUsbDevicesForAccount called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret =
        UsbManagerProxy::GetUsbManagerProxy()->AddOrRemoveAllowedOddBurnUsbDevicesForAccount(
            asyncCallbackInfo->data, FuncOperateType::REMOVE);
}

napi_value UsbManagerAddon::AddOrRemoveAllowedOddBurnUsbDevicesForAccount(napi_env env, napi_callback_info info,
    FuncOperateType operateType)
{
#ifdef FEATURE_PC_ONLY
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = (operateType == FuncOperateType::SET) ?
        "addAllowedOpticalDiscDriveBurnUsbDevicesForAccount" :
        "removeAllowedOpticalDiscDriveBurnUsbDevicesForAccount";
    addonMethodSign.argsType = {EdmAddonCommonType::CUSTOM, EdmAddonCommonType::USERID};
    addonMethodSign.argsConvert = {ConvertOddBurnUsbDevicesForAccount2Data, nullptr};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    if (operateType == FuncOperateType::SET) {
        return AddonMethodAdapterNew(env, info, addonMethodSign,
            NativeAddAllowedOddBurnUsbDevicesForAccount, NativeVoidCallbackComplete);
    }
    return AddonMethodAdapterNew(env, info, addonMethodSign,
        NativeRemoveAllowedOddBurnUsbDevicesForAccount, NativeVoidCallbackComplete);
#else
    EDMLOGW("UsbManagerAddon::AddOrRemoveAllowedOddBurnUsbDevicesForAccount Unsupported Capabilities");
    return NapiThrowErrorAsync(env, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
#endif
}

void UsbManagerAddon::NativeGetAllowedOddBurnUsbDevicesForAccount(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeGetAllowedOddBurnUsbDevicesForAccount called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret =
        UsbManagerProxy::GetUsbManagerProxy()->GetAllowedOddBurnUsbDevicesForAccount(
            asyncCallbackInfo->data, asyncCallbackInfo->reply);
}

void UsbManagerAddon::NativeGetAllowedOddBurnUsbDevicesForAccountComplete(napi_env env, napi_status status,
    void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    auto *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    if (asyncCallbackInfo->deferred == nullptr) {
        napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
        delete asyncCallbackInfo;
        return;
    }
    napi_value result = nullptr;
    if (asyncCallbackInfo->ret == ERR_OK) {
        std::vector<OddBurnUsbDevice> usbDevices;
        if (ArrayOddBurnUsbDeviceSerializer::GetInstance()->ReadRawDataFromParcel(
            asyncCallbackInfo->reply, usbDevices)) {
            napi_create_array_with_length(env, usbDevices.size(), &result);
            for (size_t i = 0; i < usbDevices.size(); i++) {
                napi_value item = OddBurnUsbDeviceToJsObj(env, usbDevices[i]);
                napi_set_element(env, result, i, item);
            }
        }
        if (result != nullptr) {
            napi_resolve_deferred(env, asyncCallbackInfo->deferred, result);
        } else {
            EDMLOGE("NativeGetAllowedOddBurnUsbDevicesForAccountComplete ReadRawDataFromParcel failed");
            napi_reject_deferred(env, asyncCallbackInfo->deferred,
                CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, asyncCallbackInfo->errcodeType));
        }
    } else {
        napi_reject_deferred(env, asyncCallbackInfo->deferred,
            CreateError(env, asyncCallbackInfo->ret, asyncCallbackInfo->errcodeType));
    }
    napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
    delete asyncCallbackInfo;
}

napi_value UsbManagerAddon::GetAllowedOpticalDiscDriveBurnUsbDevicesForAccount(napi_env env, napi_callback_info info)
{
#ifdef FEATURE_PC_ONLY
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getAllowedOpticalDiscDriveBurnUsbDevicesForAccount";
    addonMethodSign.argsType = {EdmAddonCommonType::USERID, EdmAddonCommonType::QUERY_POLICY};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.defaultArgSize = 1;
    addonMethodSign.isAsync = true;
    return AddonMethodAdapterNew(env, info, addonMethodSign,
        NativeGetAllowedOddBurnUsbDevicesForAccount, NativeGetAllowedOddBurnUsbDevicesForAccountComplete);
#else
    napi_value promise = nullptr;
    napi_deferred deferred = nullptr;
    napi_value emptyList = nullptr;
    napi_create_array(env, &emptyList);
    if (napi_create_promise(env, &deferred, &promise) == napi_ok) {
        napi_resolve_deferred(env, deferred, emptyList);
    }
    return promise;
#endif
}

int32_t UsbManagerAddon::ParseOddBurnUsbDevicesArray(napi_env env, std::vector<OddBurnUsbDevice> &usbDevices,
    napi_value object)
{
    bool isArray = false;
    napi_is_array(env, object, &isArray);
    if (!isArray) {
        return EdmReturnErrCode::PARAM_ERROR;
    }
    uint32_t arrayLength = 0;
    napi_get_array_length(env, object, &arrayLength);
    if (arrayLength > EdmConstants::ALLOWED_ODD_BURN_USB_DEVICES_MAX_SIZE) {
        EDMLOGE("ParseOddBurnUsbDevicesArray: arrayLength=%{public}d is too large", arrayLength);
        return EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    }
    for (uint32_t i = 0; i < arrayLength; i++) {
        napi_value value = nullptr;
        napi_get_element(env, object, i, &value);
        napi_valuetype valueType = napi_undefined;
        napi_typeof(env, value, &valueType);
        if (valueType != napi_object) {
            usbDevices.clear();
            return EdmReturnErrCode::PARAM_ERROR;
        }
        OddBurnUsbDevice usbDevice;
        if (!GetOddBurnUsbDeviceFromNAPI(env, value, usbDevice)) {
            usbDevices.clear();
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
        usbDevices.push_back(usbDevice);
    }
    return ERR_OK;
}

bool UsbManagerAddon::GetOddBurnUsbDeviceFromNAPI(napi_env env, napi_value value, OddBurnUsbDevice &usbDevice)
{
    int32_t vendorId = 0;
    if (!JsObjectToInt(env, value, "vendorId", true, vendorId)) {
        EDMLOGE("GetOddBurnUsbDeviceFromNAPI vendorId parse error!");
        return false;
    }
    int32_t productId = 0;
    if (!JsObjectToInt(env, value, "productId", true, productId)) {
        EDMLOGE("GetOddBurnUsbDeviceFromNAPI productId parse error!");
        return false;
    }
    std::string serial;
    if (!JsObjectToString(env, value, "serial", false, serial)) {
        EDMLOGE("GetOddBurnUsbDeviceFromNAPI serial parse error!");
        return false;
    }
    usbDevice.SetVendorId(vendorId);
    usbDevice.SetProductId(productId);
    usbDevice.SetSerial(serial);
    EDMLOGI("GetOddBurnUsbDeviceFromNAPI vendorId: %{public}d, productId: %{public}d", vendorId, productId);
    return true;
}

napi_value UsbManagerAddon::GetAllowedOpticalDiscDriveBurnUsbDevices(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::GetAllowedOpticalDiscDriveBurnUsbDevices called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getAllowedOpticalDiscDriveBurnUsbDevices";
    addonMethodSign.argsType = {EdmAddonCommonType::QUERY_POLICY};
    addonMethodSign.defaultArgSize = 1;
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeGetAllowedOddBurnUsbDevices,
        NativeGetAllowedOddBurnUsbDevicesComplete);
}

void UsbManagerAddon::NativeGetAllowedOddBurnUsbDevices(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeGetAllowedOddBurnUsbDevices called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret =
        UsbManagerProxy::GetUsbManagerProxy()->GetAllowedOddBurnUsbDevices(
            asyncCallbackInfo->data, asyncCallbackInfo->reply);
}

void UsbManagerAddon::NativeGetAllowedOddBurnUsbDevicesComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    auto *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    if (asyncCallbackInfo->deferred == nullptr) {
        napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
        delete asyncCallbackInfo;
        return;
    }
    napi_value result = nullptr;
    if (asyncCallbackInfo->ret == ERR_OK) {
        std::vector<OddBurnUsbDevice> usbDevices;
        if (ArrayOddBurnUsbDeviceSerializer::GetInstance()->ReadRawDataFromParcel(
            asyncCallbackInfo->reply, usbDevices)) {
            napi_create_array_with_length(env, usbDevices.size(), &result);
            for (size_t i = 0; i < usbDevices.size(); i++) {
                napi_value item = OddBurnUsbDeviceToJsObj(env, usbDevices[i]);
                napi_set_element(env, result, i, item);
            }
        }
        if (result != nullptr) {
            napi_resolve_deferred(env, asyncCallbackInfo->deferred, result);
        } else {
            EDMLOGE("NativeGetAllowedOddBurnUsbDevicesComplete ReadRawDataFromParcel failed");
            napi_reject_deferred(env, asyncCallbackInfo->deferred,
                CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, asyncCallbackInfo->errcodeType));
        }
    } else if (asyncCallbackInfo->ret == EdmReturnErrCode::INTERFACE_UNSUPPORTED) {
        EDMLOGW("NativeGetAllowedOddBurnUsbDevicesComplete feature unsupported, return empty list.");
        napi_create_array_with_length(env, 0, &result);
        if (result != nullptr) {
            napi_resolve_deferred(env, asyncCallbackInfo->deferred, result);
        } else {
            napi_reject_deferred(env, asyncCallbackInfo->deferred,
                CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, asyncCallbackInfo->errcodeType));
        }
    } else {
        napi_reject_deferred(env, asyncCallbackInfo->deferred,
            CreateError(env, asyncCallbackInfo->ret, asyncCallbackInfo->errcodeType));
    }
    napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
    delete asyncCallbackInfo;
}

napi_value UsbManagerAddon::OddBurnUsbDeviceToJsObj(napi_env env, const OddBurnUsbDevice &usbDevice)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));

    napi_value vendorId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, usbDevice.GetVendorId(), &vendorId));
    NAPI_CALL(env, napi_set_named_property(env, value, "vendorId", vendorId));

    napi_value productId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, usbDevice.GetProductId(), &productId));
    NAPI_CALL(env, napi_set_named_property(env, value, "productId", productId));

    if (!usbDevice.GetSerial().empty()) {
        napi_value serial = nullptr;
        NAPI_CALL(env, napi_create_string_utf8(env, usbDevice.GetSerial().c_str(), NAPI_AUTO_LENGTH, &serial));
        NAPI_CALL(env, napi_set_named_property(env, value, "serial", serial));
    }
    return value;
}

#ifdef USB_EDM_ENABLE
int32_t UsbManagerAddon::ParseUsbDeviceTypesArray(napi_env env, std::vector<USB::UsbDeviceType> &usbDeviceTypes,
    napi_value object, bool notPermissive)
{
    bool isArray = false;
    napi_is_array(env, object, &isArray);
    if (!isArray) {
        return EdmReturnErrCode::PARAM_ERROR;
    }
    uint32_t arrayLength = 0;
    napi_get_array_length(env, object, &arrayLength);
    if (arrayLength > (notPermissive ? EdmConstants::DISALLOWED_USB_DEVICES_TYPES_MAX_SIZE :
    EdmConstants::DISALLOWED_PERMISSIVE_USB_DEVICES_TYPES_MAX_SIZE)) {
        EDMLOGE("ParseUsbDeviceTypesArray: arrayLength=[%{public}u] is too large", arrayLength);
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    for (uint32_t i = 0; i < arrayLength; i++) {
        napi_value value = nullptr;
        napi_get_element(env, object, i, &value);
        napi_valuetype valueType = napi_undefined;
        napi_typeof(env, value, &valueType);
        if (valueType != napi_object) {
            usbDeviceTypes.clear();
            return EdmReturnErrCode::PARAM_ERROR;
        }
        USB::UsbDeviceType usbDeviceType;
        if (!GetUsbDeviceTypeFromNAPI(env, value, usbDeviceType, notPermissive)) { // LCOV_EXCL_BR_LINE
            usbDeviceTypes.clear();
            return EdmReturnErrCode::PARAM_ERROR;
        }
        usbDeviceTypes.push_back(usbDeviceType);
    }
    return ERR_OK;
}

bool UsbManagerAddon::GetUsbDeviceTypeFromNAPI(napi_env env, napi_value value, USB::UsbDeviceType &usbDeviceType,
    bool notPermissive)
{
    int32_t baseClass = 0;
    if (!JsObjectToInt(env, value, "baseClass", true, baseClass)) {
        EDMLOGE("GetUsbDeviceTypeFromNAPI baseClass parse error!");
        return false;
    }
    int32_t subClass = -1;
    if (!JsObjectToInt(env, value, "subClass", notPermissive, subClass)) { // LCOV_EXCL_BR_LINE
        EDMLOGE("GetUsbDeviceTypeFromNAPI subClass parse error!");
        return false;
    }
    int32_t protocol = -1;
    if (!JsObjectToInt(env, value, "protocol", notPermissive, protocol)) { // LCOV_EXCL_BR_LINE
        EDMLOGE("GetUsbDeviceTypeFromNAPI protocol parse error!");
        return false;
    }
    int32_t descriptor = -1;
    if (!JsObjectToInt(env, value, "descriptor", notPermissive, descriptor)) { // LCOV_EXCL_BR_LINE
        EDMLOGE("GetUsbDeviceTypeFromNAPI descriptor parse error!");
        return false;
    }
    if (descriptor != -1) { // LCOV_EXCL_BR_LINE
        if (!std::any_of(std::begin(DESCRIPTOR), std::end(DESCRIPTOR),
            [&](int item) { return item == descriptor; })) { // LCOV_EXCL_BR_LINE
            EDMLOGE("GetUsbDeviceTypeFromNAPI descriptor value error!");
            return false;
        }
    }
    usbDeviceType.baseClass = baseClass;
    usbDeviceType.subClass = subClass;
    usbDeviceType.protocol = protocol;
    usbDeviceType.isDeviceType = (descriptor == -1) ? false : descriptor;
    usbDeviceType.isDeviceTypeAllMatch = (descriptor == -1) ? true : false;
    EDMLOGD("GetUsbDeviceTypeFromNAPI baseClass: %{public}d, subClass: %{public}d, protocol: %{public}d, "
        "isDeviceType: %{public}d, isDeviceTypeAllMatch: %{public}d",
        baseClass, subClass, protocol, usbDeviceType.isDeviceType, usbDeviceType.isDeviceTypeAllMatch);
    return true;
}

napi_value UsbManagerAddon::UsbDeviceTypeToJsObj(napi_env env, const USB::UsbDeviceType &usbDeviceType)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));

    napi_value baseClass = nullptr;
    NAPI_CALL(env, napi_create_int32(env, usbDeviceType.baseClass, &baseClass));
    NAPI_CALL(env, napi_set_named_property(env, value, "baseClass", baseClass));

    if (usbDeviceType.subClass != -1) { // LCOV_EXCL_BR_LINE
        napi_value subClass = nullptr;
        NAPI_CALL(env, napi_create_int32(env, usbDeviceType.subClass, &subClass));
        NAPI_CALL(env, napi_set_named_property(env, value, "subClass", subClass));
    }

    if (usbDeviceType.protocol != -1) { // LCOV_EXCL_BR_LINE
        napi_value protocol = nullptr;
        NAPI_CALL(env, napi_create_int32(env, usbDeviceType.protocol, &protocol));
        NAPI_CALL(env, napi_set_named_property(env, value, "protocol", protocol));
    }

    if (!usbDeviceType.isDeviceTypeAllMatch) { // LCOV_EXCL_BR_LINE
        napi_value descriptor = nullptr;
        NAPI_CALL(env, napi_create_int32(env, usbDeviceType.isDeviceType, &descriptor));
        NAPI_CALL(env, napi_set_named_property(env, value, "descriptor", descriptor));
    }
    return value;
}
#endif

napi_value UsbManagerAddon::GetUsbSerialNumber(napi_env env, napi_callback_info info)
{
    EDMLOGI("UsbManagerAddon::GetUsbSerialNumber called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getUsbSerialNumber";
    addonMethodSign.argsType = {EdmAddonCommonType::INT32, EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    auto usbManagerProxy = UsbManagerProxy::GetUsbManagerProxy();
    if (usbManagerProxy == nullptr) {
        EDMLOGE("can not get usbManagerProxy");
        return nullptr;
    }
    std::string serial;
    int32_t ret = usbManagerProxy->GetUsbSerialNumber(adapterAddonData.data, serial);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, addonMethodSign.errcodeType));
        return nullptr;
    }
    result = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, serial.c_str(), NAPI_AUTO_LENGTH, &result));
    return result;
}

static napi_module g_usbManagerModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = UsbManagerAddon::Init,
    .nm_modname = "enterprise.usbManager",
    .nm_priv = ((void *)0),
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void UsbManagerRegister()
{
    napi_module_register(&g_usbManagerModule);
}