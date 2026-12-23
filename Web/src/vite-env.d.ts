/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** RSA public key matching the backend password-encryption key pair. */
  readonly VITE_APP_RSA_PUBLIC_KEY?: string
  /** Dev server port; build and `vite preview` ignore it. */
  readonly VITE_APP_PORT?: string
  /** Public path the app is served from, e.g. `/admin/` when deployed under a sub-path; defaults to `/`. */
  readonly VITE_BASE_PATH?: string
  /** WWAds unit id for the sidebar ad; absent in builds without ads. */
  readonly VITE_WWADS_UNIT_ID?: string
  /**
   * Web root of the ContiNew Hub workbench API. An absolute URL is called directly; a path
   * (e.g. `/hub`) is served same-origin. Empty disables Hub requests.
   */
  readonly VITE_WORKBENCH_HUB_URL?: string
  /** Dev-only proxy target behind a path `VITE_WORKBENCH_HUB_URL`; unused in builds. */
  readonly VITE_WORKBENCH_HUB_TARGET?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
