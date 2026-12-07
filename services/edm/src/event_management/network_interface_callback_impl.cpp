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

#include "network_interface_callback_impl.h"

#include <utility>

#include "edm_errors.h"
#include "edm_event_data.h"
#include "edm_log.h"
#include "event_subscription_manager.h"
#include "managed_event.h"

namespace OHOS {
namespace EDM {
namespace {
constexpr int32_t INTERFACE_LINK_UP = 0;
constexpr int32_t INTERFACE_LINK_DOWN = 1;
} // namespace

NetworkInterfaceCallbackImpl::NetworkInterfaceCallbackImpl(std::shared_ptr<std::atomic<bool>> alive,
    EventSubscriptionManager &manager)
    : alive_(std::move(alive)), manager_(manager)
{
}

int32_t NetworkInterfaceCallbackImpl::OnInterfaceAddressUpdated(const std::string &, const std::string &, int, int)
{
    return ERR_OK;
}

int32_t NetworkInterfaceCallbackImpl::OnInterfaceAddressRemoved(const std::string &, const std::string &, int, int)
{
    return ERR_OK;
}

int32_t NetworkInterfaceCallbackImpl::OnInterfaceAdded(const std::string &)
{
    return ERR_OK;
}

int32_t NetworkInterfaceCallbackImpl::OnInterfaceRemoved(const std::string &)
{
    return ERR_OK;
}

int32_t NetworkInterfaceCallbackImpl::OnInterfaceChanged(const std::string &, bool)
{
    return ERR_OK;
}

int32_t NetworkInterfaceCallbackImpl::OnInterfaceLinkStateChanged(const std::string &ifName, bool up)
{
    if (alive_ == nullptr || !alive_->load()) {
        return ERR_OK;
    }
    EDMLOGI("NetworkInterfaceCallbackImpl link state changed, ifName=%{public}s, up=%{public}d",
        ifName.c_str(), up);
    EdmEventData edmData;
    edmData.eventId = {static_cast<uint32_t>(ManagedEvent::INTERFACE_STATE_CHANGE)};
    edmData.commonEventData.SetData(ifName);
    edmData.commonEventData.SetCode(up ? INTERFACE_LINK_UP : INTERFACE_LINK_DOWN);
    manager_.DispatchEvent(edmData);
    return ERR_OK;
}

int32_t NetworkInterfaceCallbackImpl::OnRouteChanged(bool, const std::string &, const std::string &,
    const std::string &)
{
    return ERR_OK;
}

int32_t NetworkInterfaceCallbackImpl::OnDhcpSuccess(NetManagerStandard::NetsysControllerCallback::DhcpResult &)
{
    return ERR_OK;
}

int32_t NetworkInterfaceCallbackImpl::OnBandwidthReachedLimit(const std::string &, const std::string &)
{
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS
