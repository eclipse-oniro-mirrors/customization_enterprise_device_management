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

#include "network_interface_event_adapter.h"

#include <new>

#include "edm_errors.h"
#include "edm_log.h"
#include "network_interface_callback_impl.h"
#include "netsys_controller.h"

namespace OHOS {
namespace EDM {
NetworkInterfaceEventAdapter::NetworkInterfaceEventAdapter(EventSubscriptionManager &manager)
    : manager_(manager), alive_(std::make_shared<std::atomic<bool>>(true))
{
    callback_ = new (std::nothrow) NetworkInterfaceCallbackImpl(alive_, manager_);
}

NetworkInterfaceEventAdapter::~NetworkInterfaceEventAdapter()
{
    if (alive_ != nullptr) {
        alive_->store(false);
    }
}

bool NetworkInterfaceEventAdapter::SubscribeEvent()
{
    if (callback_ == nullptr) {
        EDMLOGE("NetworkInterfaceEventAdapter::SubscribeEvent callback is null");
        return false;
    }
    if (registered_) {
        return true;
    }
    if (alive_ != nullptr) {
        alive_->store(true);
    }
    int32_t ret = NetManagerStandard::NetsysController::GetInstance().RegisterCallback(callback_);
    if (ret != ERR_OK) {
        if (alive_ != nullptr) {
            alive_->store(false);
        }
        EDMLOGE("NetworkInterfaceEventAdapter::SubscribeEvent RegisterCallback failed, ret=%{public}d", ret);
        return false;
    }
    registered_ = true;
    EDMLOGI("NetworkInterfaceEventAdapter::SubscribeEvent success");
    return true;
}

bool NetworkInterfaceEventAdapter::UnsubscribeEvent()
{
    // NetsysController does not provide unregister API, stop dispatching events instead.
    if (alive_ != nullptr) {
        alive_->store(false);
    }
    registered_ = false;
    EDMLOGI("NetworkInterfaceEventAdapter::UnsubscribeEvent success");
    return true;
}
} // namespace EDM
} // namespace OHOS
