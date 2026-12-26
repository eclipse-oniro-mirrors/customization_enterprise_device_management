/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "edm_rdb_open_callback.h"

#include "edm_rdb_filed_const.h"
#include "edm_log.h"

namespace OHOS {
namespace EDM {
constexpr int32_t EDM_RDB_VERSION_TWO = 2;
constexpr int32_t EDM_RDB_VERSION_THREE = 3;
constexpr int32_t EDM_RDB_VERSION_FOUR = 4;
constexpr int32_t EDM_RDB_VERSION_FIVE = 5;
constexpr int32_t EDM_RDB_VERSION_SIX = 6;
constexpr int32_t EDM_RDB_VERSION_SEVEN = 7;
int32_t EdmRdbOpenCallback::OnCreate(NativeRdb::RdbStore &rdbStore)
{
    EDMLOGD("EdmRdbOpenCallback OnCreate : database create.");
    return NativeRdb::E_OK;
}

// LCOV_EXCL_START
int32_t EdmRdbOpenCallback::OnUpgrade(NativeRdb::RdbStore &rdbStore, int currentVersion, int targetVersion)
{
    EDMLOGD("EdmRdbOpenCallback OnUpgrade : database upgrade. currentVersion = %{public}d, newVersion = %{public}d",
        currentVersion, targetVersion);
    if (currentVersion < EDM_RDB_VERSION_TWO && targetVersion >= EDM_RDB_VERSION_TWO) {
        rdbStore.ExecuteSql("ALTER TABLE " + EdmRdbFiledConst::ADMIN_POLICIES_RDB_TABLE_NAME + " ADD COLUMN " +
            EdmRdbFiledConst::FILED_IS_DEBUG + " INTEGER DEFAULT 0;");
    }
    if (currentVersion < EDM_RDB_VERSION_THREE && targetVersion >= EDM_RDB_VERSION_THREE) {
        rdbStore.ExecuteSql("ALTER TABLE " + EdmRdbFiledConst::ADMIN_POLICIES_RDB_TABLE_NAME + " ADD COLUMN " +
            EdmRdbFiledConst::FILED_ACCESSIBLE_POLICIES + " TEXT;");
    }
    if (currentVersion < EDM_RDB_VERSION_FOUR && targetVersion >= EDM_RDB_VERSION_FOUR) {
        rdbStore.ExecuteSql("ALTER TABLE " + EdmRdbFiledConst::ADMIN_POLICIES_RDB_TABLE_NAME + " ADD COLUMN " +
            EdmRdbFiledConst::FILED_RUNNING_MODE + " INTEGER DEFAULT 0;");
    }
    if (currentVersion < EDM_RDB_VERSION_FIVE && targetVersion >= EDM_RDB_VERSION_FIVE) {
        rdbStore.ExecuteSql("ALTER TABLE " + EdmRdbFiledConst::ADMIN_POLICIES_RDB_TABLE_NAME + " ADD COLUMN " +
            EdmRdbFiledConst::FILED_ENABLE_SOURCE + " INTEGER DEFAULT 0;");
    }
    if (currentVersion < EDM_RDB_VERSION_SEVEN && targetVersion >= EDM_RDB_VERSION_SEVEN) {
        rdbStore.ExecuteSql("ALTER TABLE " + EdmRdbFiledConst::ADMIN_POLICIES_RDB_TABLE_NAME + " ADD COLUMN " +
            EdmRdbFiledConst::FILED_KEEP_ALIVE + " INTEGER DEFAULT 0;");
    }
    if (currentVersion < EDM_RDB_VERSION_SIX && targetVersion >= EDM_RDB_VERSION_SIX) {
        rdbStore.ExecuteSql("CREATE TABLE IF NOT EXISTS " + EdmRdbFiledConst::SENSITIVE_CALL_NOTIFIED_RDB_TABLE_NAME +
            " (" + EdmRdbFiledConst::FILED_ID + " INTEGER PRIMARY KEY AUTOINCREMENT," +
            EdmRdbFiledConst::FILED_USER_ID + " INTEGER NOT NULL," +
            EdmRdbFiledConst::FILED_ADMIN_NAME + " TEXT NOT NULL," +
            EdmRdbFiledConst::FILED_APP_INDEX + " INTEGER NOT NULL," +
            EdmRdbFiledConst::FILED_SENSITIVE_ID + " TEXT NOT NULL," +
            EdmRdbFiledConst::FILED_NOTIFIED_TIME + " INTEGER NOT NULL," +
            "UNIQUE(" + EdmRdbFiledConst::FILED_USER_ID + "," + EdmRdbFiledConst::FILED_ADMIN_NAME + "," +
            EdmRdbFiledConst::FILED_APP_INDEX + "," + EdmRdbFiledConst::FILED_SENSITIVE_ID + "));");
    }
    return NativeRdb::E_OK;
}
// LCOV_EXCL_STOP
} // namespace EDM
} // namespace OHOS