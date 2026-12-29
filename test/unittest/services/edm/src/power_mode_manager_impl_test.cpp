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

#include "power_mode_manager_impl.h"

#include <gtest/gtest.h>

#include <memory>

#include "ipower_mode_manager.h"
#include "power_mgr_client.h"
#include "power_mode_info.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
class PowerModeManagerImplTest : public testing::Test {
protected:
    void SetUp() override
    {
        impl_ = PowerModeManagerImpl::GetInstance();
    }

    std::shared_ptr<PowerModeManagerImpl> impl_;
};

/**
 * @tc.name: GetInstance_SingletonAndInterfaceWiring
 * @tc.desc: GetInstance returns one shared instance and wires it as the IPowerModeManager implementation.
 * @tc.type: FUNC
 */
HWTEST_F(PowerModeManagerImplTest, GetInstance_SingletonAndInterfaceWiring, TestSize.Level1)
{
    ASSERT_NE(impl_, nullptr);
    EXPECT_EQ(PowerModeManagerImpl::GetInstance(), impl_);
    EXPECT_EQ(IPowerModeManager::iInstance_, impl_.get());
    EXPECT_EQ(IPowerModeManager::GetInstance(), impl_.get());
}

/**
 * @tc.name: GetDeviceMode_DelegatesToPowerMgrClient
 * @tc.desc: GetDeviceMode returns the power manager client's current device mode unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(PowerModeManagerImplTest, GetDeviceMode_DelegatesToPowerMgrClient, TestSize.Level1)
{
    uint32_t expected = static_cast<uint32_t>(PowerMgr::PowerMgrClient::GetInstance().GetDeviceMode());
    EXPECT_EQ(impl_->GetDeviceMode(), expected);
}

/**
 * @tc.name: SetDeviceMode_InvalidMode_ExecuteTimeOut
 * @tc.desc: A mode rejected by the power service is mapped to EXECUTE_TIME_OUT instead of ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(PowerModeManagerImplTest, SetDeviceMode_InvalidMode_ExecuteTimeOut, TestSize.Level1)
{
    uint32_t invalidMode = static_cast<uint32_t>(PowerMgr::PowerMode::EXTREME_POWER_SAVE_MODE) + 1;
    ErrCode ret = impl_->SetDeviceMode(invalidMode);
    EXPECT_EQ(ret, static_cast<int32_t>(EdmReturnErrCode::EXECUTE_TIME_OUT));
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
