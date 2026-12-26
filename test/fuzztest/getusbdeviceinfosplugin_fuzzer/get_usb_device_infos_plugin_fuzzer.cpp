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

#include "get_usb_device_infos_plugin_fuzzer.h"

#include <system_ability_definition.h>

#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "get_usb_device_infos_plugin.h"
#include "ienterprise_device_mgr.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 9;
constexpr int32_t STRING_COUNT = 1;
constexpr int32_t INT32_COUNT = 2;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

void FuzzPluginDirect(GetUsbDeviceInfosPlugin &plugin, const uint8_t *data, size_t size, int32_t &pos,
    int32_t stringSize)
{
    std::string policyData = CommonFuzzer::GetString(data, pos, stringSize, size);
    int32_t userId = CommonFuzzer::GetU32Data(data, pos, size);
    MessageParcel request;
    MessageParcel reply;
    plugin.OnGetPolicy(policyData, request, reply, userId);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t stringSize = static_cast<int32_t>((size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    int32_t pos = 0;
    int32_t queryPolicy = CommonFuzzer::GetU32Data(data, pos, size);
    uint32_t code = EdmInterfaceCode::GET_USB_DEVICE_INFOS;
    code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET), code);
    MessageParcel parcel;
    parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    parcel.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    parcel.WriteInt32(queryPolicy);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data, size, parcel);

    GetUsbDeviceInfosPlugin plugin;
    FuzzPluginDirect(plugin, data, size, pos, stringSize);
    return 0;
}
} // namespace EDM
} // namespace OHOS
