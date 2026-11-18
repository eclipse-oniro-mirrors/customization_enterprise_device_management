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

#include <gtest/gtest.h>
#include <string>

#include "edm_constants.h"
#include "edm_ipc_interface_code.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
class VirtualManagerProxyConstantsTest : public testing::Test {
protected:
    void SetUp() override {};

    void TearDown() override {};
};

/**
 * @tc.name: VirtualManagerPolicyInterfaceCodes
 * @tc.desc: Verify interface codes of virtual app install control policies.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyConstantsTest, VirtualManagerPolicyInterfaceCodes, TestSize.Level1)
{
    EXPECT_EQ(static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS), 1215U);
    EXPECT_EQ(static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS), 1216U);
}

/**
 * @tc.name: VirtualManagerPolicyNames
 * @tc.desc: Verify policy names of virtual app install control policies.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyConstantsTest, VirtualManagerPolicyNames, TestSize.Level1)
{
    EXPECT_TRUE(std::string(PolicyName::POLICY_DISALLOWED_UNINSTALL_APPS) == "disallowed_uninstall_apps");
    EXPECT_TRUE(std::string(PolicyName::POLICY_ALLOWED_INSTALL_APPS) == "allowed_install_apps");
}

/**
 * @tc.name: VirtualManagerPermission
 * @tc.desc: Verify permission of virtual app install control policies.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualManagerProxyConstantsTest, VirtualManagerPermission, TestSize.Level1)
{
    EXPECT_TRUE(std::string(EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL) ==
        "ohos.permission.ENTERPRISE_MANAGE_VIRTUAL");
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
