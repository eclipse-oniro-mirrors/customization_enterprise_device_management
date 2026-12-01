/*
 * Copyright (c) 2026-2026 Huawei Device Co., Ltd.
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

#ifndef SERVICES_EDM_INCLUDE_EVENT_MANAGEMENT_I_EVENT_SOURCE_ADAPTER_H
#define SERVICES_EDM_INCLUDE_EVENT_MANAGEMENT_I_EVENT_SOURCE_ADAPTER_H

namespace OHOS {
namespace EDM {

enum class AdapterType {
    COMMON_EVENT,
    APP_LIFECYCLE,
    USER_AUTH,
    USB_DEVICE_CONTROL,
    ANS_SUBSCRIBER,
    NETWORK_INTERFACE,
};

class IEventSourceAdapter {
public:
    virtual ~IEventSourceAdapter() = default;
    virtual bool SubscribeEvent() = 0;
    virtual bool UnsubscribeEvent() = 0;
    virtual AdapterType GetAdapterType() const = 0;
};
} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_INCLUDE_EVENT_MANAGEMENT_I_EVENT_SOURCE_ADAPTER_H
