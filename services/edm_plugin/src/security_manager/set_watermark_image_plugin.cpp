/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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
#include "set_watermark_image_plugin.h"
#include "security_label.h"

#include <chrono>
#include <fcntl.h>
#include <fstream>
#include <random>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <chrono>
#include <thread>
#include "edm_constants.h"
#include "edm_event_data.h"
#include "edm_ipc_interface_code.h"
#include "iplugin_event_subscribe_manager.h"
#include "func_code.h"
#include "func_code_utils.h"
#include "ipolicy_manager.h"
#include "iservice_registry.h"
#include "iplugin_manager.h"
#include "managed_event.h"
#include "os_account_manager.h"
#include "plugin_manager.h"
#include "policy_manager.h"
#include "system_ability_definition.h"
#include "transaction/rs_interfaces.h"
#include "watermark_image_serializer.h"
#include "window_manager.h"
#include "wm_common.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT =
    IPluginManager::GetInstance()->AddPlugin(std::make_shared<SetWatermarkImagePlugin>());
const std::string WATERMARK_IMAGE_DIR_PATH = "/data/service/el1/public/edm/watermark/";
const std::string FILE_PREFIX = "edm_";
const std::string DATA_LEVEL_S4 = "s4";
constexpr int32_t MAX_POLICY_NUM = 100;
constexpr int32_t MIX_ROW_NUM = 1;
constexpr int32_t MIX_COL_NUM = 1;
constexpr int32_t MAX_ROW_NUM = 255;
constexpr int32_t MAX_COL_NUM = 255;
constexpr int32_t WATERMARK_RETRY_SECONDS = 5;
constexpr int32_t RANDOM_NUM_MAX = 9999;
SetWatermarkImagePlugin::SetWatermarkImagePlugin()
{
    EDMLOGI("SetWatermarkImagePlugin InitPlugin...");
    policyCode_ = EdmInterfaceCode::WATERMARK_IMAGE;
    policyName_ = PolicyName::POLICY_WATERMARK_IMAGE_POLICY;
    permissionConfig_.typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SECURITY);
    permissionConfig_.apiType = IPlugin::ApiType::PUBLIC;
    needSave_ = true;
    this->SetPluginUnloadFlag(false); // 此处是为了避免dlclose对应so出现的稳定性问题，如果dlclose无问题可以删除。
}

ErrCode SetWatermarkImagePlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
    HandlePolicyData &policyData, int32_t userId)
{
    uint32_t typeCode = FUNC_TO_OPERATE(funcCode);
    FuncOperateType type = FuncCodeUtils::ConvertOperateType(typeCode);
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> currentData;
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> mergeData;
    auto serializer = WatermarkImageSerializer::GetInstance();
    if (!serializer->Deserialize(policyData.policyData, currentData) ||
        !serializer->Deserialize(policyData.mergePolicyData, mergeData)) {
        EDMLOGE("SetWatermarkImagePlugin::CancelWatermarkImage Deserialize current policy and merge policy failed.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    if (type != FuncOperateType::SET && type != FuncOperateType::REMOVE) {
        EDMLOGE("SetWatermarkImagePlugin::OnHandlePolicy get invalid operate type:%{public}u", typeCode);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    ErrCode ret = EdmReturnErrCode::SYSTEM_ABNORMALLY;
    if (type == FuncOperateType::SET) {
        ret = SetPolicy(data, currentData, mergeData);
    } else if (type == FuncOperateType::REMOVE) {
        ret = CancelWatermarkImage(data, currentData, mergeData);
    }
    if (FAILED(ret)) {
        return ret;
    }

    std::string afterHandle;
    std::string afterMerge;
    if (!serializer->Serialize(currentData, afterHandle) || !serializer->Serialize(mergeData, afterMerge)) {
        EDMLOGE("SetWatermarkImagePlugin::OnHandlePolicy Serialize current policy and merge policy failed.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    policyData.isChanged = (afterHandle != policyData.policyData);
    if (policyData.isChanged) {
        policyData.policyData = afterHandle;
    }
    policyData.mergePolicyData = afterMerge;
    return ERR_OK;
}

ErrCode SetWatermarkImagePlugin::SetPolicy(MessageParcel &data,
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> &currentData,
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> &mergeData)
{
    EDMLOGD("SetWatermarkImagePlugin start SetPolicy");
    std::string type = data.ReadString();
    if (type == EdmConstants::SecurityManager::SET_SINGLE_WATERMARK_TYPE) {
        WatermarkParam param;
        if (!GetWatermarkParam(param, data)) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        return SetSingleWatermarkImage(param, currentData, mergeData);
    } else if (type == EdmConstants::SecurityManager::SET_PROCESS_WATERMARK_BY_PID) {
        int32_t pid = data.ReadInt32();
        bool enabled = data.ReadBool();
        std::string fileName = data.ReadString();
        if (pid <= 0 || fileName.empty()) {
            EDMLOGE("SetPolicy SET_PROCESS_WATERMARK_BY_PID param error");
            return EdmReturnErrCode::PARAM_ERROR;
        }
        return SetProcessWatermarkByPid(pid, fileName, enabled);
    }
    EDMLOGE("SetWatermarkImagePlugin::SetPolicy get unknown watermark type");
    return EdmReturnErrCode::SYSTEM_ABNORMALLY;
}

ErrCode SetWatermarkImagePlugin::CancelWatermarkImage(MessageParcel &data,
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> &currentData,
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> &mergeData)
{
    EDMLOGI("SetWatermarkImagePlugin CancelWatermarkImage start");
    std::string bundleName = data.ReadString();
    int32_t accountId = data.ReadInt32();
    if (bundleName.empty() || accountId <= 0) {
        EDMLOGE("SetWatermarkImagePlugin CancelWatermarkImage param error");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    auto key = std::make_pair(bundleName, accountId);
    auto it = currentData.find(key);
    if (it != currentData.end()) {
        std::string filePath = WATERMARK_IMAGE_DIR_PATH + it->second.fileName;
        SetProcessWatermark(bundleName, it->second.fileName, accountId, false);
        if (!SetWatermarkToRS(it->second.fileName, nullptr)) {
            EDMLOGE("SetWatermarkToRS fail");
            return EdmReturnErrCode::PARAM_ERROR;
        }
        currentData.erase(key);
        int32_t ret = remove(filePath.c_str());
        if (ret != 0) {
            EDMLOGE("SetWatermarkImagePlugin SetWatermarkImage remove failed");
        }
    }
    for (auto item : currentData) {
        mergeData[item.first] = item.second;
    }
    return ERR_OK;
}

void SetWatermarkImagePlugin::SetAllWatermarkImage()
{
    EDMLOGI("SetAllWatermarkImage");
    std::string policyData;
    auto policyManager = IPolicyManager::GetInstance();
    policyManager->GetPolicy("", PolicyName::POLICY_WATERMARK_IMAGE_POLICY, policyData, EdmConstants::DEFAULT_USER_ID);
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> currentData;
    auto serializer = WatermarkImageSerializer::GetInstance();
    serializer->Deserialize(policyData, currentData);
    if (currentData.empty()) {
        return;
    }
    for (auto it = currentData.begin(); it != currentData.end(); it++) {
        EDMLOGI("SetAllWatermarkImage fileName=%{public}s", it->second.fileName.c_str());
        auto pixelMap = GetImageFromUrlUint8(it->second);
        if (pixelMap == nullptr) {
            EDMLOGE("SetAllWatermarkImage GetImageFromUrlUint8 null");
            continue;
        }
        int32_t intervalsRow = it->second.intervalsRow;
        int32_t intervalsCol = it->second.intervalsCol;
        if (!SetWatermarkToRS(it->second.fileName, pixelMap, intervalsRow, intervalsCol)) {
            EDMLOGE("SetWatermarkToRS fail");
            return;
        }
    }
}

ErrCode SetWatermarkImagePlugin::SetSingleWatermarkImage(WatermarkParam &param,
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> &currentData,
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> &mergeData)
{
    auto pixelMap =
        CreatePixelMapFromUint8(reinterpret_cast<const uint8_t *>(param.pixels), param.size, param.width, param.height);
    auto key = std::make_pair(param.bundleName, param.accountId);
    if (mergeData.find(key) != mergeData.end()) {
        EDMLOGE("SetWatermarkImagePlugin policy failed, other admin have already set the watermark for this bundle.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::string oldFileName;
    if (currentData.find(key) != currentData.end()) {
        oldFileName = currentData[key].fileName;
    }
    std::string fileName = GenerateUniqueFileName();
    std::string filePath = WATERMARK_IMAGE_DIR_PATH + fileName;
    currentData[key] = WatermarkImageType{fileName, param.width, param.height, param.intervalsRow, param.intervalsCol};
    for (auto item : currentData) {
        mergeData[item.first] = item.second;
    }
    if (mergeData.size() > MAX_POLICY_NUM) {
        EDMLOGE("SetWatermarkImagePlugin policy max");
        return EdmReturnErrCode::PARAM_ERROR;
    }

    int32_t intervalsRow = param.hasPropertyParam ? param.intervalsRow : 0;
    int32_t intervalsCol = param.hasPropertyParam ? param.intervalsCol : 0;
    if (!SetWatermarkToRS(fileName, pixelMap, intervalsRow, intervalsCol)) {
        EDMLOGE("SetWatermarkToRS fail");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    if (!SetImageUint8(param.pixels, param.size, filePath)) {
        EDMLOGE("SetWatermarkImagePlugin SetImageUint8 error.fileName=%{public}s", fileName.c_str());
        return EdmReturnErrCode::PARAM_ERROR;
    }
    if (!oldFileName.empty()) {
        std::string oldFilePath = WATERMARK_IMAGE_DIR_PATH + oldFileName;
        int32_t ret = remove(oldFilePath.c_str());
        if (ret != 0) {
            EDMLOGE("SetWatermarkImagePlugin SetWatermarkImage remove failed");
        }
        SetProcessWatermark(param.bundleName, oldFileName, param.accountId, false);
    }
    SetProcessWatermark(param.bundleName, fileName, param.accountId, true);
    return ERR_OK;
}

bool SetWatermarkImagePlugin::GetWatermarkParam(WatermarkParam &param, MessageParcel &data)
{
    param.bundleName = data.ReadString();
    param.accountId = data.ReadInt32();
    param.width = data.ReadInt32();
    param.height = data.ReadInt32();
    param.size = data.ReadInt32();
    if (param.size <= 0 || param.size > EdmConstants::MAX_WATERMARK_IMAGE_SIZE) {
        EDMLOGE("GetWatermarkParam size error");
        return false;
    }
    param.SetPixels(const_cast<void*>(data.ReadRawData(param.size)));
    if (param.pixels == nullptr) {
        EDMLOGE("GetWatermarkParam pixels error");
        return false;
    }
    param.intervalsRow = data.ReadInt32();
    param.intervalsCol = data.ReadInt32();
    param.hasPropertyParam = data.ReadBool();
    if (param.bundleName.empty() || param.width <= 0 || param.height <= 0 || param.accountId <= 0) {
        EDMLOGE("GetWatermarkParam param error");
        return false;
    }
    if (param.hasPropertyParam && !IsRowColParamValid(param.intervalsRow, param.intervalsCol)) {
        return false;
    }
    return true;
}

bool SetWatermarkImagePlugin::SetWatermarkToRS(const std::string &name, std::shared_ptr<Media::PixelMap> watermarkImg,
    int32_t intervalsRow, int32_t intervalsCol)
{
    EDMLOGI("SetWatermarkToRS %{public}s, intervalsRow=%{public}d, intervalsCol=%{public}d", name.c_str(),
        intervalsRow, intervalsCol);
    uint32_t rowCount = static_cast<uint32_t>(intervalsRow);
    uint32_t colCount = static_cast<uint32_t>(intervalsCol);
    return Rosen::RSInterfaces::GetInstance().SetWatermark(name, watermarkImg,
        Rosen::SaSurfaceWatermarkMaxSize::SA_WATER_MARK_DEFAULT_SIZE, rowCount, colCount);
}

void SetWatermarkImagePlugin::SetProcessWatermark(const std::string &bundleName, const std::string &fileName,
    int32_t accountId, bool enabled)
{
    EDMLOGI("SetProcessWatermark start, bundleName %{public}s", bundleName.c_str());
    if (fileName.empty()) {
        return;
    }
    auto appManager = GetAppManager();
    if (appManager == nullptr) {
        EDMLOGE("SetProcessWatermark IAppMgr null.");
        return;
    }
    std::vector<AppExecFwk::RunningProcessInfo> infos;
    int res = appManager->GetRunningProcessInformation(bundleName, accountId, infos);
    if (res != ERR_OK) {
        EDMLOGE("GetRunningProcessInformation fail!");
        return;
    }
    for (const auto& info : infos) {
        if (info.pid_ == 0) {
            EDMLOGD("GetRunning Process Information pid empty");
            continue;
        }
        EDMLOGI("SetProcessWatermark pid %{public}d", info.pid_);
        SetProcessWatermarkByPid(info.pid_, fileName, enabled);
        if (!enabled) {
            Rosen::RSInterfaces::GetInstance().ClearSurfaceWatermark(info.pid_, fileName);
        }
    }
}

ErrCode SetWatermarkImagePlugin::SetProcessWatermarkByPid(int32_t pid, const std::string &fileName, bool enabled)
{
    EDMLOGI("SetProcessWatermarkByPid start, pid %{public}d, enabled %{public}d", pid, enabled);
    if (fileName.empty() || pid <= 0) {
        EDMLOGE("SetProcessWatermarkByPid param error");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    Rosen::WMError ret = Rosen::WindowManager::GetInstance().SetProcessWatermark(pid, fileName, enabled);
    if (ret != Rosen::WMError::WM_OK) {
        EDMLOGE("SetProcessWatermarkByPid fail! pid=%{public}d, code: %{public}d", pid, ret);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

bool SetWatermarkImagePlugin::SetImageUint8(const void *pixels, int32_t size, const std::string &url)
{
    EDMLOGI("SetImageUint8 start");
    std::ofstream outfile(url, std::ios::binary);
    if (outfile.fail()) {
        EDMLOGE("SetImageUint8 Open file fail!");
        return false;
    }
    outfile.write(reinterpret_cast<const char *>(pixels), static_cast<std::streamsize>(size));
    outfile.close();
    if (chmod(url.c_str(), S_IRUSR | S_IWUSR) != 0) {
        EDMLOGE("SetImageUint8 chmod fail!");
        return false;
    }
    if (!FileManagement::ModuleSecurityLabel::SecurityLabel::SetSecurityLabel(url, DATA_LEVEL_S4)) {
        EDMLOGE("SetImageUint8 SetSecurityLabel fail!");
        return false;
    }
    return true;
}

std::shared_ptr<Media::PixelMap> SetWatermarkImagePlugin::GetImageFromUrlUint8(const WatermarkImageType &imageType)
{
    EDMLOGI("GetImageFromUrlUint8 start");
    std::string filePath = WATERMARK_IMAGE_DIR_PATH + imageType.fileName;
    std::ifstream infile(filePath, std::ios::binary | std::ios::ate);
    if (infile.fail()) {
        EDMLOGE("Open file fail! fileName=%{public}s", imageType.fileName.c_str());
        return nullptr;
    }
    std::streamsize size = infile.tellg();
    if (size <= 0 || size >= EdmConstants::MAX_WATERMARK_IMAGE_SIZE) {
        EDMLOGE("GetImageFromUrlUint8 size %{public}d", (int32_t)size);
        infile.close();
        return nullptr;
    }
    infile.seekg(0, std::ios::beg);
    uint8_t* data = (uint8_t*) malloc(size);
    if (data == nullptr) {
        EDMLOGE("GetImageFromUrlUint8 malloc fail");
        infile.close();
        return nullptr;
    }
    infile.read(reinterpret_cast<char *>(data), size);
    infile.close();
    auto pixelMap = CreatePixelMapFromUint8(data, size, imageType.width, imageType.height);
    free(data);
    return pixelMap;
}

std::shared_ptr<Media::PixelMap> SetWatermarkImagePlugin::CreatePixelMapFromUint8(const uint8_t *data, size_t size,
    int32_t width, int32_t height)
{
    Media::InitializationOptions opt;
    opt.size.width = width;
    opt.size.height = height;
    opt.editable = true;
    auto pixelMap = Media::PixelMap::Create(opt);
    if (pixelMap == nullptr) {
        EDMLOGE("CreatePixelMapFromUint8 Create PixelMap error");
        return nullptr;
    }
    uint32_t ret = pixelMap->WritePixels(data, size);
    if (ret != ERR_OK) {
        EDMLOGE("CreatePixelMapFromUint8 WritePixels error");
        return nullptr;
    }
    return pixelMap;
}

// LCOV_EXCL_START
bool SetWatermarkImagePlugin::SubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("SetWatermarkImagePlugin SubscribeEvent manager is nullptr");
        return false;
    }
    bool ret1 = manager->SubscribeEvent(PolicyName::POLICY_WATERMARK_IMAGE_POLICY,
        static_cast<uint32_t>(ManagedEvent::APP_START),
        EdmInterfaceCode::WATERMARK_IMAGE, false, false);
    if (!ret1) {
        EDMLOGE("SetWatermarkImagePlugin SubscribeEvent APP_START failed");
    }
    bool ret2 = manager->SubscribeEvent(PolicyName::POLICY_WATERMARK_IMAGE_POLICY,
        static_cast<uint32_t>(ManagedEvent::APP_STOP),
        EdmInterfaceCode::WATERMARK_IMAGE, false, false);
    if (!ret2) {
        EDMLOGE("SetWatermarkImagePlugin SubscribeEvent APP_STOP failed");
    }
    return ret1 && ret2;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
bool SetWatermarkImagePlugin::UnsubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("SetWatermarkImagePlugin UnsubscribeEvent manager is nullptr");
        return false;
    }
    manager->UnsubscribeEvent(PolicyName::POLICY_WATERMARK_IMAGE_POLICY,
        static_cast<uint32_t>(ManagedEvent::APP_START));
    manager->UnsubscribeEvent(PolicyName::POLICY_WATERMARK_IMAGE_POLICY,
        static_cast<uint32_t>(ManagedEvent::APP_STOP));
    return true;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void SetWatermarkImagePlugin::OnPluginEvent(const std::string &adminName, HandlePolicyData &policyData,
    const EdmEventData &data, int32_t userId)
{
    const auto &appData = data.appProcessData;
    int32_t accountId = -1;
    AccountSA::OsAccountManager::GetOsAccountLocalIdFromUid(appData.uid, accountId);
    if (appData.bundleName.empty() || accountId <= 0 || appData.pid <= 0) {
        return;
    }
    std::string fileName = GetWatermarkFileNameForBundle(policyData.mergePolicyData, appData.bundleName, accountId);
    bool isAppStart = data.eventId.code == static_cast<uint32_t>(ManagedEvent::APP_START);
    ErrCode ret = SetProcessWatermarkByPid(appData.pid, fileName, isAppStart);
    if (ret != ERR_OK) {
        EDMLOGI("SetWatermarkImagePlugin::OnPluginEvent retry after delay, pid=%{public}d", appData.pid);
        std::thread([this, pid = appData.pid, fileName, isAppStart]() {
            std::this_thread::sleep_for(std::chrono::seconds(WATERMARK_RETRY_SECONDS));
            ErrCode retryRet = SetProcessWatermarkByPid(pid, fileName, isAppStart);
            if (retryRet != ERR_OK) {
                EDMLOGE("SetWatermarkImagePlugin::OnPluginEvent retry failed, pid=%{public}d", pid);
            }
        }).detach();
    }
}
// LCOV_EXCL_STOP

std::string SetWatermarkImagePlugin::GetWatermarkFileNameForBundle(const std::string &policyData,
    const std::string &bundleName, int32_t accountId)
{
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> currentData;
    auto serializer = WatermarkImageSerializer::GetInstance();
    serializer->Deserialize(policyData, currentData);
    auto iter = currentData.find(std::pair<std::string, int32_t>{bundleName, accountId});
    if (iter == currentData.end() || iter->second.fileName.empty()) {
        return "";
    }
    return iter->second.fileName;
}

sptr<AppExecFwk::IAppMgr> SetWatermarkImagePlugin::GetAppManager()
{
    auto sysAbilityMgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (sysAbilityMgr == nullptr) {
        EDMLOGE("GetRemoteObjectOfSystemAbility fail.");
        return nullptr;
    }
    auto remoteObject = sysAbilityMgr->GetSystemAbility(APP_MGR_SERVICE_ID);
    if (remoteObject == nullptr) {
        EDMLOGE("GetSystemAbility fail.");
        return nullptr;
    }
    return iface_cast<AppExecFwk::IAppMgr>(remoteObject);
}

ErrCode SetWatermarkImagePlugin::OnAdminRemove(const std::string &adminName, const std::string &policyData,
    const std::string &mergeData, int32_t userId)
{
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> currentData;
    auto serializer = WatermarkImageSerializer::GetInstance();
    serializer->Deserialize(policyData, currentData);
    for (auto it = currentData.begin(); it != currentData.end(); ++it) {
        SetProcessWatermark(it->first.first, it->second.fileName, it->first.second, false);
        if (!SetWatermarkToRS(it->second.fileName, nullptr)) {
            EDMLOGE("SetWatermarkToRS fail");
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
    }
    return ERR_OK;
}

ErrCode SetWatermarkImagePlugin::GetOthersMergePolicyData(const std::string &adminName, int32_t userId,
    std::string &othersMergePolicyData)
{
    AdminValueItemsMap adminValues;
    IPolicyManager::GetInstance()->GetAdminByPolicyName(GetPolicyName(), adminValues);
    EDMLOGD("IPluginTemplate::GetOthersMergePolicyData %{public}s value size %{public}d.", GetPolicyName().c_str(),
        (uint32_t)adminValues.size());
    if (adminValues.empty()) {
        return ERR_OK;
    }
    auto entry = adminValues.find(adminName);
    if (entry != adminValues.end()) {
        adminValues.erase(entry);
    }
    if (adminValues.empty()) {
        return ERR_OK;
    }
    std::map<std::pair<std::string, int32_t>, WatermarkImageType> mergeData;
    auto serializer = WatermarkImageSerializer::GetInstance();
    for (const auto &item : adminValues) {
        std::map<std::pair<std::string, int32_t>, WatermarkImageType> dataItem;
        if (!item.second.empty()) {
            if (!serializer->Deserialize(item.second, dataItem)) {
                EDMLOGE("SetWatermarkImagePlugin::GetOthersMergePolicyData Deserialize failed");
                return EdmReturnErrCode::SYSTEM_ABNORMALLY;
            }
        }
        for (auto policy : dataItem) {
            mergeData[policy.first] = policy.second;
        }
    }
    if (!serializer->Serialize(mergeData, othersMergePolicyData)) {
        EDMLOGE("SetWatermarkImagePlugin::GetOthersMergePolicyData Serialize failed");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

void SetWatermarkImagePlugin::OnOtherServiceStart(int32_t systemAbilityId)
{
    SetAllWatermarkImage();
}

bool SetWatermarkImagePlugin::IsRowColParamValid(int32_t row, int32_t col)
{
    if (row < MIX_ROW_NUM || row > MAX_ROW_NUM || col < MIX_COL_NUM || col > MAX_COL_NUM) {
        EDMLOGE("SetWatermarkImagePlugin row or col param invalid");
        return false;
    }
    return true;
}

std::string SetWatermarkImagePlugin::GenerateUniqueFileName()
{
    auto now = std::chrono::system_clock::now();
    auto timestamp = std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count();
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, RANDOM_NUM_MAX);
    return FILE_PREFIX + std::to_string(timestamp) + "_" + std::to_string(dis(gen));
}
} // namespace EDM
} // namespace OHOS
