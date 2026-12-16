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

#include <fcntl.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include "edm_constants.h"
#include "install_inhouse_apps_serializer.h"
#include "utils.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
const std::string NULL_DEVICE_PATH = "/dev/null";
const std::string MANIFEST_A = "{\"app\":{\"bundleName\":\"com.test.a\"}}";
const std::string MANIFEST_B = "{\"app\":{\"bundleName\":\"com.test.b\"}}";

struct ModuleSpec {
    std::string name;
    int32_t fd = -1;
};

/*
 * Mirrors the addon write order, which is the cross-process protocol of INSTALL_INHOUSE_APPS:
 * manifest, hasModuleInfos, moduleCount, then the name/fd pairs. One request carries one
 * application, so there is no outer count any more. A change here must be matched by a change
 * there, which is why this is the executable statement of that order.
 */
void WriteRequest(MessageParcel &data, const std::string &manifest, bool hasModuleInfos,
    const std::vector<ModuleSpec> &modules)
{
    data.WriteString(manifest);
    data.WriteInt32(hasModuleInfos ? 1 : 0);
    data.WriteInt32(static_cast<int32_t>(modules.size()));
    for (const auto &module : modules) {
        data.WriteString(module.name);
        data.WriteFileDescriptor(module.fd);
    }
}

bool IsHandleOpen(int32_t fd)
{
    return fd >= 0 && fcntl(fd, F_GETFD) != -1;
}

std::vector<int32_t> OpenTestFds(size_t count)
{
    std::vector<int32_t> fds;
    for (size_t i = 0; i < count; ++i) {
        int32_t fd = open(NULL_DEVICE_PATH.c_str(), O_RDONLY);
        if (fd < 0) {
            break;
        }
        fds.emplace_back(fd);
    }
    return fds;
}

// A handle transferred within one process can arrive as a duplicate of the written number, so
// cleanup only touches the ones still open and never closes the same descriptor twice.
void CloseIfStillOpen(const std::vector<int32_t> &fds)
{
    for (int32_t fd : fds) {
        if (IsHandleOpen(fd)) {
            close(fd);
        }
    }
}

std::vector<int32_t> ReceivedFds(const InstallInhouseAppsInfo &info)
{
    std::vector<int32_t> received;
    for (const auto &module : info.moduleInfos) {
        received.emplace_back(module.fd);
    }
    return received;
}
} // namespace

class InstallInhouseAppsSerializerTest : public testing::Test {
public:
    static void SetUpTestSuite(void);
    static void TearDownTestSuite(void);
};

void InstallInhouseAppsSerializerTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void InstallInhouseAppsSerializerTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
}

/**
 * @tc.name: TestGetPolicyAllFieldsRestored
 * @tc.desc: Test GetPolicy restores every field in the order the addon wrote it, handles included.
 * @tc.type: FUNC
 */
HWTEST_F(InstallInhouseAppsSerializerTest, TestGetPolicyAllFieldsRestored, TestSize.Level1)
{
    std::vector<int32_t> fds = OpenTestFds(2);
    MessageParcel data;
    WriteRequest(data, MANIFEST_A, !fds.empty(),
        { { "entry", fds.size() > 0 ? fds[0] : -1 }, { "feature", fds.size() > 1 ? fds[1] : -1 } });

    InstallInhouseAppsInfo result;
    auto serializer = InstallInhouseAppsSerializer::GetInstance();
    EXPECT_TRUE(serializer->GetPolicy(data, result));
    EXPECT_EQ(result.manifest, MANIFEST_A);
    EXPECT_EQ(result.hasModuleInfos, !fds.empty());
    EXPECT_EQ(result.moduleInfos.size(), fds.size());
    if (result.moduleInfos.size() == 2) {
        EXPECT_EQ(result.moduleInfos[0].name, "entry");
        EXPECT_EQ(result.moduleInfos[1].name, "feature");
    }
    // Whatever the read produced is owned by the plugin from now on, and the cleanups below have to
    // run even when an assertion failed, hence EXPECT_* rather than ASSERT_*.
    CloseIfStillOpen(ReceivedFds(result));
    CloseIfStillOpen(fds);
}

/**
 * @tc.name: TestGetPolicyDistinguishesMissingFromEmptyModuleInfos
 * @tc.desc: Test hasModuleInfos separates "not provided" from "provided as an empty array".
 * @tc.type: FUNC
 */
HWTEST_F(InstallInhouseAppsSerializerTest, TestGetPolicyDistinguishesMissingFromEmptyModuleInfos, TestSize.Level1)
{
    auto serializer = InstallInhouseAppsSerializer::GetInstance();

    MessageParcel omitted;
    WriteRequest(omitted, MANIFEST_A, false, {});
    InstallInhouseAppsInfo omittedResult;
    EXPECT_TRUE(serializer->GetPolicy(omitted, omittedResult));
    EXPECT_FALSE(omittedResult.hasModuleInfos);
    EXPECT_TRUE(omittedResult.moduleInfos.empty());

    MessageParcel provided;
    provided.WriteString(MANIFEST_B);
    provided.WriteInt32(1);
    provided.WriteInt32(0);
    InstallInhouseAppsInfo providedResult;
    EXPECT_TRUE(serializer->GetPolicy(provided, providedResult));
    EXPECT_TRUE(providedResult.hasModuleInfos);
    EXPECT_TRUE(providedResult.moduleInfos.empty());
}

/**
 * @tc.name: TestGetPolicyModuleCountOutOfRange
 * @tc.desc: Test a negative or absurd module count is a malformed payload, and no unbounded read
 *           follows it.
 * @tc.type: FUNC
 */
HWTEST_F(InstallInhouseAppsSerializerTest, TestGetPolicyModuleCountOutOfRange, TestSize.Level1)
{
    auto serializer = InstallInhouseAppsSerializer::GetInstance();

    MessageParcel overBound;
    overBound.WriteString(MANIFEST_A);
    overBound.WriteInt32(1);
    overBound.WriteInt32(EdmConstants::DEFAULT_LOOP_MAX_SIZE + 1);
    InstallInhouseAppsInfo overBoundResult;
    EXPECT_FALSE(serializer->GetPolicy(overBound, overBoundResult));
    EXPECT_TRUE(overBoundResult.moduleInfos.empty());

    MessageParcel negative;
    negative.WriteString(MANIFEST_A);
    negative.WriteInt32(1);
    negative.WriteInt32(-2);
    InstallInhouseAppsInfo negativeResult;
    EXPECT_FALSE(serializer->GetPolicy(negative, negativeResult));
    EXPECT_TRUE(negativeResult.moduleInfos.empty());
}

/**
 * @tc.name: TestGetPolicyManifestFieldIsReadFirst
 * @tc.desc: Test the manifest is read as the leading field, so a payload missing it is rejected
 *           instead of being mistaken for a module list.
 * @tc.type: FUNC
 */
HWTEST_F(InstallInhouseAppsSerializerTest, TestGetPolicyManifestFieldIsReadFirst, TestSize.Level1)
{
    MessageParcel data;
    // moduleInfos present with one pair, but no manifest written in front of it. Reading the
    // leading int32 as a manifest length leaves the following fields misaligned, so the reader
    // must reject the payload rather than fall back to interpreting it as a module list.
    data.WriteInt32(1);
    data.WriteInt32(1);
    data.WriteString("entry");
    data.WriteFileDescriptor(-1);

    InstallInhouseAppsInfo result;
    auto serializer = InstallInhouseAppsSerializer::GetInstance();
    EXPECT_FALSE(serializer->GetPolicy(data, result));
    EXPECT_NE(result.manifest, "entry");
    EXPECT_TRUE(result.moduleInfos.empty());
}

/**
 * @tc.name: TestPassthroughManifestIsNeverParsed
 * @tc.desc: Test any manifest text is handed over byte-identical, an unparseable one included;
 *           reading app.bundleName is the plugin's job, not this reader's.
 * @tc.type: FUNC
 */
HWTEST_F(InstallInhouseAppsSerializerTest, TestPassthroughManifestIsNeverParsed, TestSize.Level1)
{
    const std::string garbageManifest = "{ not-json ]]] {{{ \"module\": ";
    MessageParcel data;
    WriteRequest(data, garbageManifest, false, {});

    InstallInhouseAppsInfo result;
    auto serializer = InstallInhouseAppsSerializer::GetInstance();
    EXPECT_TRUE(serializer->GetPolicy(data, result));
    EXPECT_EQ(result.manifest, garbageManifest);
}

/**
 * @tc.name: TestGetPolicyEmptyManifestStillReadsRemainingFields
 * @tc.desc: Test an empty manifest is not rejected here; the emptiness rule belongs to the plugin.
 * @tc.type: FUNC
 */
HWTEST_F(InstallInhouseAppsSerializerTest, TestGetPolicyEmptyManifestStillReadsRemainingFields, TestSize.Level1)
{
    std::vector<int32_t> fds = OpenTestFds(1);
    MessageParcel data;
    WriteRequest(data, std::string(), !fds.empty(), { { "entry", fds.empty() ? -1 : fds[0] } });

    InstallInhouseAppsInfo result;
    auto serializer = InstallInhouseAppsSerializer::GetInstance();
    EXPECT_TRUE(serializer->GetPolicy(data, result));
    EXPECT_TRUE(result.manifest.empty());
    EXPECT_EQ(result.moduleInfos.size(), fds.size());
    CloseIfStillOpen(ReceivedFds(result));
    CloseIfStillOpen(fds);
}

/**
 * @tc.name: TestSerializeDeserializeWritePolicyMergePolicy
 * @tc.desc: Test the four unused serializer hooks succeed: this policy is never stored or merged.
 * @tc.type: FUNC
 */
HWTEST_F(InstallInhouseAppsSerializerTest, TestSerializeDeserializeWritePolicyMergePolicy, TestSize.Level1)
{
    auto serializer = InstallInhouseAppsSerializer::GetInstance();
    InstallInhouseAppsInfo config;
    config.manifest = MANIFEST_A;
    config.hasModuleInfos = true;
    config.moduleInfos.push_back(InstallInhouseModuleInfo { "entry", -1 });

    std::string jsonString;
    ASSERT_TRUE(serializer->Serialize(config, jsonString));
    ASSERT_TRUE(serializer->Deserialize(jsonString, config));

    MessageParcel reply;
    ASSERT_TRUE(serializer->WritePolicy(reply, config));
    std::vector<InstallInhouseAppsInfo> data = { config };
    InstallInhouseAppsInfo merged;
    ASSERT_TRUE(serializer->MergePolicy(data, merged));
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
