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
 
#include "set_switch_status_plugin.h"

#ifdef NFC_EDM_ENABLE
#include "nfc_controller.h"
#endif
#include "parameters.h"
#include "wifi_device.h"
#ifdef WIFI_EDM_ENABLE
#include "inner_api/wifi_hotspot.h"
#endif

#include "edm_bluetooth_manager_impl.h"
#include "edm_ipc_interface_code.h"
#include "edm_json_builder.h"
#include "external_manager_factory.h"
#include "iadmin_manager.h"
#include "iedm_bluetooth_manager.h"
#include "iextra_policy_notification.h"
#include "ipc_skeleton.h"
#include "ipolicy_manager.h"
#include "iplugin_manager.h"
#include "os_account_manager.h"
#include "override_interface_name.h"

namespace OHOS {
namespace EDM {
const std::string MDM_BLUETOOTH_PROP = "persist.edm.prohibit_bluetooth";
const std::string MDM_WIFI_PROP = "persist.edm.wifi_enable";
const std::string PARAM_FORCE_OPEN_WIFI = "persist.edm.force_open_wifi";
const std::string PARAM_FORCE_ENABLE_BLUETOOTH = "persist.edm.force_enable_bluetooth";
#ifdef WIFI_EDM_ENABLE
const std::string PARAM_EDM_TETHERING_DISALLOWED = "persist.edm.tethering_disallowed";
#endif
#ifdef NFC_EDM_ENABLE
const std::string PARAM_FORCE_ENABLE_NFC = "persist.edm.force_enable_nfc";
const std::string PARAM_EDM_NFC_DISABLE = "persist.edm.nfc_disable";
#endif
const int32_t MIN_ADMIN_NUMBER = 1;
 
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(SetSwitchStatusPlugin::GetPlugin());
 
void SetSwitchStatusPlugin::InitPlugin(std::shared_ptr<IPluginTemplate<SetSwitchStatusPlugin,
    std::vector<SwitchParam>>> ptr)
{
    EDMLOGI("SetSwitchStatusPlugin InitPlugin...");
    std::map<IPlugin::PermissionType, std::string> typePermissions;
    typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SETTINGS);
    typePermissions.emplace(IPlugin::PermissionType::BYOD_DEVICE_ADMIN,
        EdmPermission::PERMISSION_PERSONAL_MANAGE_RESTRICTIONS);
    IPlugin::PolicyPermissionConfig config = IPlugin::PolicyPermissionConfig(typePermissions, IPlugin::ApiType::PUBLIC);
    ptr->InitAttribute(EdmInterfaceCode::SET_SWITCH_STATUS, PolicyName::POLICY_SET_SWITCH_STATUS, config, true);
    ptr->SetSerializer(SwitchParamSerializer::GetInstance());
    ptr->SetOnHandlePolicyListener(&SetSwitchStatusPlugin::OnSetPolicy, FuncOperateType::SET);
    ptr->SetOnAdminRemoveListener(&SetSwitchStatusPlugin::OnAdminRemove);
}

bool SetSwitchStatusPlugin::IsByodAdmin()
{
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    std::string bundleName =
        std::make_shared<ExternalManagerFactory>()->CreateAccessTokenManager()->GetHapTokenBundleName(tokenId);
    int32_t currentId = 0;
    if (FAILED(AccountSA::OsAccountManager::GetOsAccountLocalIdFromUid(IPCSkeleton::GetCallingUid(), currentId))) {
        EDMLOGE("SetSwitchStatusPlugin::IsByodAdmin get userId failed.");
        return false;
    }
    auto adminType = IAdminManager::GetInstance()->GetAdminTypeByName(bundleName, currentId);
    return adminType == AdminType::BYOD;
}
 
ErrCode SetSwitchStatusPlugin::OnSetPolicy(std::vector<SwitchParam> &paramVec, MessageParcel &reply)
{
    int32_t ret = ERR_OK;
    if (paramVec.size() <= 0) {
        EDMLOGE("SetSwitchStatusPlugin::OnSetPolicy paramVec size is abnormally");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    SwitchParam param = paramVec[0];
    EDMLOGI("SetSwitchStatusPlugin OnSetPolicy %{public}d, %{public}d",
        static_cast<int32_t>(param.key), static_cast<int32_t>(param.status));
    if (param.status == SwitchStatus::FORCE_ON && IsByodAdmin()) {
        EDMLOGE("SetSwitchStatusPlugin::OnSetPolicy failed, because is ByodAdmin and force on");
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    switch (param.key) {
        case SwitchKey::BLUETOOTH:
            ret = OnSetBluetoothStatus(param.status);
            break;
        case SwitchKey::WIFI:
            ret = OnSetWifiStatus(param.status);
            break;
#ifdef WIFI_EDM_ENABLE
        case SwitchKey::HOTSPOT:
            ret = OnSetHotspotStatus(param.status);
            break;
#endif
#ifdef NFC_EDM_ENABLE
        case SwitchKey::NFC:
            ret = OnSetNFCStatus(param.status);
            break;
#endif
        default:
            EDMLOGE("SetSwitchStatusPlugin::OnSetPolicy unsupported switch key: %{public}d",
                static_cast<int32_t>(param.key));
            ret = EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    reply.WriteInt32(ret);
    if (ret == EdmReturnErrCode::INTERFACE_UNSUPPORTED) {
        SwitchParamSerializer::GetInstance()->WritePolicy(reply, paramVec);
    }
    if (ret == ERR_OK) {
        std::string params = EdmJsonBuilder()
            .Add("key", static_cast<int32_t>(param.key))
            .Add("status", static_cast<int32_t>(param.status))
            .Build();
        IExtraPolicyNotification::GetInstance()->NotifyPolicyChanged(
            OverrideInterfaceName::DeviceSettings::SET_SWITCH_STATUS, params);
    }
    return ret;
}

ErrCode SetSwitchStatusPlugin::OnGetPolicy(std::string &policyData, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
    int32_t key = data.ReadInt32();
    if (key <= static_cast<int32_t>(SwitchKey::UNKNOWN) || key >= static_cast<int32_t>(SwitchKey::END)) {
        EDMLOGE("SetSwitchStatusPlugin::OnGetPolicy switchKey invalid");
        reply.WriteInt32(EdmReturnErrCode::INTERFACE_UNSUPPORTED);
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    SwitchKey switchKey = static_cast<SwitchKey>(key);
    SwitchStatus status = SwitchStatus::UNKNOWN;
    ErrCode ret = ERR_OK;
    switch (switchKey) {
        case SwitchKey::BLUETOOTH:
            ret = OnGetBluetoothStatus(status);
            break;
        case SwitchKey::WIFI:
            ret = OnGetWifiStatus(status);
            break;
        case SwitchKey::HOTSPOT:
            ret = OnGetHotspotStatus(status);
            break;
        case SwitchKey::NFC:
            ret = OnGetNFCStatus(status);
            break;
        default:
            ret = EdmReturnErrCode::INTERFACE_UNSUPPORTED;
            break;
    }

    reply.WriteInt32(ret);
    if (ret == ERR_OK) {
        reply.WriteInt32(static_cast<int32_t>(status));
    }
    return ret;
}

// LCOV_EXCL_START
ErrCode SetSwitchStatusPlugin::OnGetBluetoothStatus(SwitchStatus &status)
{
    if (system::GetBoolParameter(MDM_BLUETOOTH_PROP, false)) {
        status = SwitchStatus::OFF;
        return ERR_OK;
    }
    if (system::GetBoolParameter(PARAM_FORCE_ENABLE_BLUETOOTH, false)) {
        status = SwitchStatus::FORCE_ON;
        return ERR_OK;
    }
    int32_t btState = IEdmBluetoothManager::GetInstance()->GetBtState();
    if (btState == -1) {
        EDMLOGE("SetSwitchStatusPlugin::OnGetBluetoothStatus get bt state failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    status = (btState == static_cast<int32_t>(EdmBluetoothState::TURN_ON)) ? SwitchStatus::ON : SwitchStatus::OFF;
    return ERR_OK;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode SetSwitchStatusPlugin::OnGetWifiStatus(SwitchStatus &status)
{
    if (system::GetBoolParameter(MDM_WIFI_PROP, false)) {
        status = SwitchStatus::OFF;
        return ERR_OK;
    }
    if (system::GetBoolParameter(PARAM_FORCE_OPEN_WIFI, false)) {
        status = SwitchStatus::FORCE_ON;
        return ERR_OK;
    }
    std::shared_ptr<Wifi::WifiDevice> devicePtr = Wifi::WifiDevice::GetInstance(WIFI_DEVICE_ABILITY_ID);
    if (devicePtr == nullptr) {
        EDMLOGE("SetSwitchStatusPlugin::OnGetWifiStatus WifiDevice null");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    bool isActive = false;
    devicePtr->IsWifiActive(isActive);
    status = isActive ? SwitchStatus::ON : SwitchStatus::OFF;
    return ERR_OK;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode SetSwitchStatusPlugin::OnGetNFCStatus(SwitchStatus &status)
{
#ifdef NFC_EDM_ENABLE
    EDMLOGI("SetSwitchStatusPlugin OnGetNFCStatus in");
    if (system::GetBoolParameter(PARAM_EDM_NFC_DISABLE, false)) {
        status = SwitchStatus::OFF;
        return ERR_OK;
    }
    if (system::GetBoolParameter(PARAM_FORCE_ENABLE_NFC, false)) {
        status = SwitchStatus::FORCE_ON;
        return ERR_OK;
    }
    int32_t nfcState = NFC::KITS::NfcController::GetInstance().GetNfcState();
    status = (nfcState == static_cast<int32_t>(NFC::KITS::NfcState::STATE_ON)) ? SwitchStatus::ON : SwitchStatus::OFF;
    return ERR_OK;
#else
    status = SwitchStatus::OFF;
    return ERR_OK;
#endif
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode SetSwitchStatusPlugin::OnSetNFCStatus(SwitchStatus status)
{
#ifdef NFC_EDM_ENABLE
    EDMLOGI("SetSwitchStatusPlugin OnSetNFCStatus in");
    ErrCode ret = ERR_OK;
    if (IsByodAdmin()) {
        EDMLOGE("SetSwitchStatusPlugin::OnSetNFCStatus failed, because is ByodAdmin");
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    if (system::GetBoolParameter(PARAM_EDM_NFC_DISABLE, false)) {
        EDMLOGE("SetSwitchStatusPlugin OnSetNFCStatus on failed, because nfc has disabled");
        return EdmReturnErrCode::ENTERPRISE_POLICES_DENIED;
    }
    if (status == SwitchStatus::ON) {
        system::SetParameter(PARAM_FORCE_ENABLE_NFC, "false");
        ret = NFC::KITS::NfcController::GetInstance().TurnOn();
    } else if (status == SwitchStatus::OFF) {
        system::SetParameter(PARAM_FORCE_ENABLE_NFC, "false");
        ret = NFC::KITS::NfcController::GetInstance().TurnOff();
    } else if (status == SwitchStatus::FORCE_ON) {
        if (system::GetBoolParameter(PARAM_FORCE_ENABLE_NFC, false)) {
            EDMLOGI("SetSwitchStatusPlugin OnSetNFCStatus nfc has force enabled");
            return ERR_OK;
        }
        system::SetParameter(PARAM_FORCE_ENABLE_NFC, "true");
        ret = NFC::KITS::NfcController::GetInstance().TurnOn();
    } else {
        EDMLOGE("SetSwitchStatusPlugin::OnSetNFCStatus invalid status: %{public}d", static_cast<int32_t>(status));
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (ret != ERR_OK) {
        EDMLOGE("SetSwitchStatusPlugin:OnSetNFCStatus send request fail. %{public}d", ret);
        return EdmReturnErrCode::SWITCH_STATUS_FAILED;
    }
    return ERR_OK;
#else
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
#endif
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode SetSwitchStatusPlugin::OnSetBluetoothStatus(SwitchStatus status)
{
    if (system::GetBoolParameter(MDM_BLUETOOTH_PROP, false)) {
        EDMLOGE("SetSwitchStatusPlugin OnSetBluetoothStatus failed, because bluetooth disabled");
        return EdmReturnErrCode::ENTERPRISE_POLICES_DENIED;
    }
    bool ret = false;
    if (status == SwitchStatus::ON) {
        system::SetParameter(PARAM_FORCE_ENABLE_BLUETOOTH, "false");
        ret = IEdmBluetoothManager::GetInstance()->EnableBle();
    } else if (status == SwitchStatus::OFF) {
        system::SetParameter(PARAM_FORCE_ENABLE_BLUETOOTH, "false");
        ret = IEdmBluetoothManager::GetInstance()->DisableBt();
    } else if (status == SwitchStatus::FORCE_ON) {
        return ForceEnableBluetooth();
    } else {
        EDMLOGE("SetSwitchStatusPlugin::OnSetBluetoothStatus invalid status: %{public}d",
            static_cast<int32_t>(status));
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (!ret) {
        EDMLOGE("SetSwitchStatusPlugin:OnSetBluetoothStatus send request fail. %{public}d", ret);
        return EdmReturnErrCode::SWITCH_STATUS_FAILED;
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode SetSwitchStatusPlugin::OnSetWifiStatus(SwitchStatus status)
{
    if (system::GetBoolParameter(MDM_WIFI_PROP, false)) {
        EDMLOGE("SetSwitchStatusPlugin OnSetWifiStatus failed, because wifi disabled");
        return EdmReturnErrCode::ENTERPRISE_POLICES_DENIED;
    }
    if (!system::SetParameter(PARAM_FORCE_OPEN_WIFI, "false")) {
        EDMLOGE("SetSwitchStatusPlugin:OnSetWifiStatus SetParameter fail. ");
        return EdmReturnErrCode::SWITCH_STATUS_FAILED;
    }
    std::shared_ptr<Wifi::WifiDevice> devicePtr = Wifi::WifiDevice::GetInstance(WIFI_DEVICE_ABILITY_ID);
    if (devicePtr == nullptr) {
        EDMLOGE("SetSwitchStatusPlugin:OnSetWifiStatus WifiDevice null");
        return EdmReturnErrCode::SWITCH_STATUS_FAILED;
    }
    int32_t ret = Wifi::WIFI_OPT_SUCCESS;
    if (status == SwitchStatus::ON) {
        ret = devicePtr->EnableWifi();
    } else if (status == SwitchStatus::OFF) {
        ret = devicePtr->DisableWifi();
    } else if (status == SwitchStatus::FORCE_ON) {
        ret = devicePtr->EnableWifi();
        if (ret != Wifi::WIFI_OPT_SUCCESS || !system::SetParameter(PARAM_FORCE_OPEN_WIFI, "true")) {
            EDMLOGE("SetSwitchStatusPlugin:OnSetWifiStatus SetParameter fail or send request fail. %{public}d", ret);
            return EdmReturnErrCode::SWITCH_STATUS_FAILED;
        }
    } else {
        EDMLOGE("SetSwitchStatusPlugin::OnSetWifiStatus invalid status: %{public}d", static_cast<int32_t>(status));
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (ret != Wifi::WIFI_OPT_SUCCESS) {
        EDMLOGE("SetSwitchStatusPlugin:OnSetWifiStatus send request fail. %{public}d", ret);
        return EdmReturnErrCode::SWITCH_STATUS_FAILED;
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode SetSwitchStatusPlugin::OnSetHotspotStatus(SwitchStatus status)
{
#ifdef WIFI_EDM_ENABLE
    if (status == SwitchStatus::FORCE_ON) {
        EDMLOGE("SetSwitchStatusPlugin OnSetHotspotStatus failed, hotspot not support force on");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (system::GetBoolParameter(PARAM_EDM_TETHERING_DISALLOWED, false)) {
        EDMLOGE("SetSwitchStatusPlugin OnSetHotspotStatus failed, because tethering disallowed");
        return EdmReturnErrCode::ENTERPRISE_POLICES_DENIED;
    }
    auto hotspot = Wifi::WifiHotspot::GetInstance(WIFI_HOTSPOT_ABILITY_ID);
    if (hotspot == nullptr) {
        EDMLOGE("SetSwitchStatusPlugin::OnSetHotspotStatus WifiHotspot null");
        return EdmReturnErrCode::SWITCH_STATUS_FAILED;
    }
    int32_t ret = Wifi::WIFI_OPT_SUCCESS;
    if (status == SwitchStatus::ON) {
        ret = hotspot->EnableHotspot();
    } else if (status == SwitchStatus::OFF) {
        ret = hotspot->DisableHotspot();
    } else {
        EDMLOGE("SetSwitchStatusPlugin::OnSetHotspotStatus invalid status: %{public}d",
            static_cast<int32_t>(status));
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (ret != Wifi::WIFI_OPT_SUCCESS) {
        EDMLOGE("SetSwitchStatusPlugin:OnSetHotspotStatus send request fail. %{public}d", ret);
        return EdmReturnErrCode::SWITCH_STATUS_FAILED;
    }
    return ERR_OK;
#else
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
#endif
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode SetSwitchStatusPlugin::OnGetHotspotStatus(SwitchStatus &status)
{
#ifdef WIFI_EDM_ENABLE
    if (system::GetBoolParameter(PARAM_EDM_TETHERING_DISALLOWED, false)) {
        status = SwitchStatus::OFF;
        return ERR_OK;
    }
    auto hotspot = Wifi::WifiHotspot::GetInstance(WIFI_HOTSPOT_ABILITY_ID);
    if (hotspot == nullptr) {
        EDMLOGE("SetSwitchStatusPlugin::OnGetHotspotStatus WifiHotspot null");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    bool isHotspotActive = false;
    int32_t ret = hotspot->IsHotspotActive(isHotspotActive);
    if (ret != Wifi::WIFI_OPT_SUCCESS) {
        EDMLOGE("SetSwitchStatusPlugin:OnGetHotspotStatus IsHotspotActive fail. %{public}d", ret);
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    status = isHotspotActive ? SwitchStatus::ON : SwitchStatus::OFF;
    return ERR_OK;
#else
    status = SwitchStatus::OFF;
    return ERR_OK;
#endif
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode SetSwitchStatusPlugin::ForceEnableBluetooth()
{
    if (system::GetBoolParameter(PARAM_FORCE_ENABLE_BLUETOOTH, false)) {
        return ERR_OK;
    }
    bool ret = false;
    ret = IEdmBluetoothManager::GetInstance()->EnableBle();
    if (!ret || !system::SetParameter(PARAM_FORCE_ENABLE_BLUETOOTH, "true")) {
        EDMLOGE("SetSwitchStatusPlugin:ForceEnableBluetooth send request fail or SetParameter fail.");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

ErrCode SetSwitchStatusPlugin::OnAdminRemove(const std::string &adminName, std::vector<SwitchParam> &dataVec,
    std::vector<SwitchParam> &mergeData, int32_t userId)
{
    std::unordered_map<std::string, std::string> adminListMap;
    auto policyManager = IPolicyManager::GetInstance();
    policyManager->GetAdminByPolicyName(PolicyName::POLICY_SET_SWITCH_STATUS,
        adminListMap, userId);
    if (adminListMap.size() > MIN_ADMIN_NUMBER) {
        EDMLOGI("SetSwitchStatusPlugin OnAdminRemove has other admin");
        return ERR_OK;
    }
    system::SetParameter(PARAM_FORCE_ENABLE_BLUETOOTH, "false");
    system::SetParameter(PARAM_FORCE_OPEN_WIFI, "false");
#ifdef NFC_EDM_ENABLE
    system::SetParameter(PARAM_FORCE_ENABLE_NFC, "false");
#endif
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS