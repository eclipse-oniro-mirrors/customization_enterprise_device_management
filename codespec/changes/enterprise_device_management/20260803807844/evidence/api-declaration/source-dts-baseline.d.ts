// 需求方提供的接口定义原文（会话输入基线，逐字保存；TASK-1 的 en/zh 声明 diff 以此 + spec「API 规格定义」为准）
// 归属：@ohos.enterprise.virtualManager（新模块，enterprise.virtualManager）；QueryPolicy 归属 @ohos.enterprise.common（已存在，@since 26.0.1）

  /**
   * Adds applications to the uninstallation blocklist. After being added, the applications in the blocklist cannot be
   * uninstalled. For example, an enterprise can add necessary enterprise applications to the uninstallation blocklist
   * to prevent them from being uninstalled by mistake, ensuring the security of enterprise device management.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - Names of the applications to be added to the blocklist.
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function addDisallowedUninstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * Removes applications from the uninstallation blocklist. After being removed, the applications can be uninstalled
   * normally. For example, when an enterprise no longer needs to protect certain applications, it can remove them from
   * the blocklist to allow normal uninstallation.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - Names of the applications to be removed from the blocklist.
   * @param { number } accountId - User User account ID.
   *     The value must be greater than or equal to 0.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function removeDisallowedUninstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * Obtains applications in the uninstallation blocklist.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @param { common.QueryPolicy } [queryPolicy] - Query policy.
   * @returns { Array<string> } Names of the applications in the uninstallation blocklist.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function getDisallowedUninstallApps(accountId: number, queryPolicy?: common.QueryPolicy): Array<string>;

  /**
   * Adds applications to the installation allowlist. After being added, only applications in the allowlist can be
   * installed. For example, an enterprise can add only approved enterprise applications to the installation allowlist
   * to ensure that only authorized applications are installed on enterprise devices.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - Names of the applications to be added to the allowlist.
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function addAllowedInstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * Removes applications from the installation allowlist. After being removed, the restriction on installing only
   * applications in the allowlist is removed. For example, when an enterprise no longer needs to restrict application
   * installation, it can remove applications from the allowlist.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - Names of the applications to be removed from the allowlist.
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function removeAllowedInstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * Obtains applications in the installation allowlist.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @param { common.QueryPolicy } [queryPolicy] - Query policy.
   * @returns { Array<string> } Names of the applications in the installation allowlist.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function getAllowedInstallApps(accountId: number, queryPolicy?: common.QueryPolicy): Array<string>;

  // ==== @ohos.enterprise.common（已存在，@since 26.0.1，此处为需求方粘贴的参照） ====
  /**
   * The policy of query enterprise device management policy.
   *
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.0.1
   */
  export enum QueryPolicy {
    /**
     * Query the policy set by self.
     *
     * @syscap SystemCapability.Customization.EnterpriseDeviceManager
     * @stagemodelonly
     * @since 26.0.1
     */
    SELF = 0,

    /**
     * Query the policy set by all administrators.
     *
     * @syscap SystemCapability.Customization.EnterpriseDeviceManager
     * @stagemodelonly
     * @since 26.0.1
     */
    ALL = 1
  }
