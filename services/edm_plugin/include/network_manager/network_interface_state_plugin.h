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

#ifndef SERVICES_EDM_PLUGIN_INCLUDE_NETWORK_MANAGER_NETWORK_INTERFACE_STATE_PLUGIN_H
#define SERVICES_EDM_PLUGIN_INCLUDE_NETWORK_MANAGER_NETWORK_INTERFACE_STATE_PLUGIN_H

#include "edm_constants.h"
#include "iplugin.h"

namespace OHOS {
namespace EDM {
class NetworkInterfaceStatePlugin : public IPlugin {
public:
    NetworkInterfaceStatePlugin();
    ErrCode OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
        HandlePolicyData &policyData, int32_t userId) override;
    ErrCode OnGetPolicy(std::string &policyData, MessageParcel &data, MessageParcel &reply, int32_t userId) override;

protected:
    virtual int32_t SetInterfaceState(const std::string &ifaceName, NetworkInterfaceState state);
    virtual int32_t GetInterfaceState(const std::string &ifaceName, NetworkInterfaceState &state);
};
} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_PLUGIN_INCLUDE_NETWORK_MANAGER_NETWORK_INTERFACE_STATE_PLUGIN_H
