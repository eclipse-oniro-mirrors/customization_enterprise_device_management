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

#ifndef SERVICES_EDM_INCLUDE_EVENT_MANAGEMENT_NETWORK_INTERFACE_CALLBACK_IMPL_H
#define SERVICES_EDM_INCLUDE_EVENT_MANAGEMENT_NETWORK_INTERFACE_CALLBACK_IMPL_H

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>

#include "netsys_controller_callback.h"

namespace OHOS {
namespace EDM {
class EventSubscriptionManager;

class NetworkInterfaceCallbackImpl : public NetManagerStandard::NetsysControllerCallback {
public:
    explicit NetworkInterfaceCallbackImpl(std::shared_ptr<std::atomic<bool>> alive,
        EventSubscriptionManager &manager);
    ~NetworkInterfaceCallbackImpl() override = default;

    int32_t OnInterfaceAddressUpdated(const std::string &ifName, const std::string &address,
        int prefixLength, int flags) override;
    int32_t OnInterfaceAddressRemoved(const std::string &ifName, const std::string &address,
        int prefixLength, int flags) override;
    int32_t OnInterfaceAdded(const std::string &ifName) override;
    int32_t OnInterfaceRemoved(const std::string &ifName) override;
    int32_t OnInterfaceChanged(const std::string &ifName, bool up) override;
    int32_t OnInterfaceLinkStateChanged(const std::string &ifName, bool up) override;
    int32_t OnRouteChanged(bool changed, const std::string &ifName, const std::string &destination,
        const std::string &nextHop) override;
    int32_t OnDhcpSuccess(NetManagerStandard::NetsysControllerCallback::DhcpResult &dhcpResult) override;
    int32_t OnBandwidthReachedLimit(const std::string &limitName, const std::string &iface) override;

private:
    std::shared_ptr<std::atomic<bool>> alive_;
    EventSubscriptionManager &manager_;
};
} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_INCLUDE_EVENT_MANAGEMENT_NETWORK_INTERFACE_CALLBACK_IMPL_H
