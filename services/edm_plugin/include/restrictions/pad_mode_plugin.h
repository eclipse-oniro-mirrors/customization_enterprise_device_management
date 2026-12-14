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

#ifndef SERVICES_EDM_PLUGIN_INCLUDE_PAD_MODE_PLUGIN_H
#define SERVICES_EDM_PLUGIN_INCLUDE_PAD_MODE_PLUGIN_H

#include "basic_bool_plugin.h"

namespace OHOS {
namespace EDM {
// 禁用 PAD 模式：PC（2in1）设备大桌面 PAD 模式管控。
// 禁用时写入 persist.edm.pad_mode_disable 参数（基类按 persistParam_ 持久化，重启生效），
// 控制中心/设置/系统手势服务读取该参数置灰并拦截 PAD 模式入口。
class PadModePlugin : public BasicBoolPlugin {
public:
    PadModePlugin();
};
} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_PLUGIN_INCLUDE_PAD_MODE_PLUGIN_H
