import { z } from 'zod'
import { useQueryClient } from '@tanstack/react-query'
import { optionKeys, siteOptionKeys } from '@/lib/query-keys'

import { http } from '@/lib/http'
import { getSessionId } from '@/lib/auth-session'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { uploadSiteLogo } from '@/lib/api/platform-policies'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { useRef } from 'react'

import { ConfigPanelHeader } from './config-panel-header'
import { ConfigPanelError, ConfigPanelSkeleton } from './config-panel-states'
import { ConfigResetDialog } from './config-reset-dialog'
import { ImageUploadField } from './image-upload-field'
import { SitePreview } from './site-preview'
import { TextField } from './text-field'
import { type OptionMap, useOptionForm } from './use-option-form'

const nonBlank = (message: string) => z.string().trim().min(1, message)

const schema = z.object({
  SITE_LOGO: z.string(),
  SITE_FAVICON: z.string(),
  SITE_TITLE: nonBlank('请输入系统名称').max(18, '系统名称最多 18 个字符'),
  SITE_DESCRIPTION: nonBlank('请输入系统描述'),
  SITE_COPYRIGHT: nonBlank('请输入版权声明'),
  SITE_BEIAN: z.string().max(30, '备案号最多 30 个字符')
})

type SiteFormState = z.infer<typeof schema>

function toForm(optionMap: OptionMap): SiteFormState {
  return {
    SITE_LOGO: optionMap.SITE_LOGO?.value || '',
    SITE_FAVICON: optionMap.SITE_FAVICON?.value || '',
    SITE_TITLE: optionMap.SITE_TITLE?.value || '',
    SITE_DESCRIPTION: optionMap.SITE_DESCRIPTION?.value || '',
    SITE_COPYRIGHT: optionMap.SITE_COPYRIGHT?.value || '',
    SITE_BEIAN: optionMap.SITE_BEIAN?.value || ''
  }
}

const isRequired = (field: keyof SiteFormState) => !schema.shape[field].safeParse('').success

export function ConfigSite() {
  const session = getSessionId()
  const cache = useQueryClient()
  const selectedLogo = useRef<File | null>(null)
  type View = {
    siteName: string
    siteDescription: string
    siteCopyright: string
    icpText: string
    siteLogoUrl: string
    siteFavicon: string
    defaultSiteName: string
  }
  const endpoint = '/system/settings/customization'
  async function saveSite(value: SiteFormState, resetLogo = false) {
    const opToken = await silentOperationToken(OpTokenScopes.systemSettingsWrite, session)
    if (!session || getSessionId() !== session) throw new Error('登录身份已变更')
    await http.post(
      endpoint,
      {
        siteName: value.SITE_TITLE,
        siteDescription: value.SITE_DESCRIPTION,
        siteCopyright: value.SITE_COPYRIGHT,
        siteFavicon: value.SITE_FAVICON,
        icpText: value.SITE_BEIAN,
        resetLogo,
        opToken
      },
      { silent: true }
    )
    if (selectedLogo.current && !resetLogo) {
      try {
        await uploadSiteLogo(selectedLogo.current, session)
      } catch (error) {
        void cache.invalidateQueries({ queryKey: siteOptionKeys.all })
        void cache.invalidateQueries({ queryKey: optionKeys.list('SITE') })
        throw new Error('网站信息已保存，Logo 上传失败。请重试保存。', { cause: error })
      }
    }
    selectedLogo.current = null
  }
  const adapter = {
    list: async (signal: AbortSignal) => {
      const v = await http.get<View>(endpoint, { signal })
      return [
        ['SITE_TITLE', '系统名称', v.siteName],
        ['SITE_DESCRIPTION', '系统描述', v.siteDescription],
        ['SITE_COPYRIGHT', '版权声明', v.siteCopyright],
        ['SITE_BEIAN', '备案号', v.icpText],
        ['SITE_LOGO', '系统 Logo', v.siteLogoUrl],
        ['SITE_FAVICON', '网站图标', v.siteFavicon]
      ].map(([code, name, value], id) => ({ code, name, value, id }))
    },
    save: saveSite,
    reset: async () => {
      const v = await http.get<View>(endpoint)
      await saveSite(
        {
          SITE_TITLE: v.defaultSiteName,
          SITE_DESCRIPTION: 'ADMS 设备管理系统',
          SITE_COPYRIGHT: v.defaultSiteName,
          SITE_FAVICON: '',
          SITE_LOGO: '',
          SITE_BEIAN: ''
        },
        true
      )
    }
  }

  const {
    form,
    formProps,
    optionMap,
    isLoading,
    isError,
    refetch,
    isSubmitting,
    isEdit,
    setIsEdit,
    cancelEdit,
    resetForm,
    resetToDefault,
    isResetting,
    resetDialogOpen,
    setResetDialogOpen
  } = useOptionForm({ category: 'SITE', toForm, schema, adapter })

  if (isLoading) {
    return <ConfigPanelSkeleton variant="card" />
  }

  if (isError) {
    return <ConfigPanelError onRetry={() => void refetch()} />
  }

  return (
    <>
      <form {...formProps} aria-label="网站基础配置" className="grid grid-cols-1 gap-5 xl:grid-cols-2">
        <div className="flex flex-col gap-4 rounded-xl border bg-card p-4 sm:p-5">
          <ConfigPanelHeader
            title="网站基础配置"
            description="设置系统的名称、Logo、图标与版权等基础信息"
            canUpdate={Boolean(session)}
            isEdit={isEdit}
            isSubmitting={isSubmitting}
            onEdit={() => setIsEdit(true)}
            onResetDefault={() => setResetDialogOpen(true)}
            onResetForm={() => {
              selectedLogo.current = null
              resetForm()
            }}
            onCancel={() => {
              selectedLogo.current = null
              cancelEdit()
            }}
            variant="card"
          />

          <div className="flex flex-col gap-3.5">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <form.Field name="SITE_LOGO" validators={{ onSubmit: schema.shape.SITE_LOGO }}>
                {field => (
                  <ImageUploadField
                    label={optionMap.SITE_LOGO?.name}
                    description={optionMap.SITE_LOGO?.description}
                    value={field.state.value}
                    onFile={file => {
                      selectedLogo.current = file
                      const reader = new FileReader()
                      reader.onload = () => {
                        if (selectedLogo.current === file) field.handleChange(String(reader.result))
                      }
                      reader.readAsDataURL(file)
                    }}
                    disabled={!isEdit}
                  />
                )}
              </form.Field>

              <form.Field name="SITE_FAVICON" validators={{ onSubmit: schema.shape.SITE_FAVICON }}>
                {field => (
                  <ImageUploadField
                    label={optionMap.SITE_FAVICON?.name}
                    description={optionMap.SITE_FAVICON?.description}
                    accept="image/png,image/jpeg,image/webp,.ico"
                    previewClassName="size-7 object-contain"
                    invalidFileMessage="请选择有效的图标文件"
                    value={field.state.value}
                    onChange={field.handleChange}
                    disabled={!isEdit}
                  />
                )}
              </form.Field>
            </div>

            <div className="grid grid-cols-1 items-start gap-4 sm:grid-cols-2">
              <form.Field name="SITE_TITLE" validators={{ onSubmit: schema.shape.SITE_TITLE }}>
                {field => (
                  <TextField
                    field={field}
                    label={optionMap.SITE_TITLE?.name}
                    description={optionMap.SITE_TITLE?.description}
                    placeholder="请输入系统名称"
                    maxLength={18}
                    required={isRequired('SITE_TITLE')}
                    disabled={!isEdit}
                  />
                )}
              </form.Field>

              <form.Field name="SITE_BEIAN" validators={{ onSubmit: schema.shape.SITE_BEIAN }}>
                {field => (
                  <TextField
                    field={field}
                    label={optionMap.SITE_BEIAN?.name}
                    description={optionMap.SITE_BEIAN?.description}
                    placeholder="请输入备案号"
                    maxLength={30}
                    required={isRequired('SITE_BEIAN')}
                    disabled={!isEdit}
                  />
                )}
              </form.Field>
            </div>

            <form.Field name="SITE_COPYRIGHT" validators={{ onSubmit: schema.shape.SITE_COPYRIGHT }}>
              {field => (
                <TextField
                  field={field}
                  label={optionMap.SITE_COPYRIGHT?.name}
                  description={optionMap.SITE_COPYRIGHT?.description}
                  placeholder="请输入版权声明"
                  required={isRequired('SITE_COPYRIGHT')}
                  disabled={!isEdit}
                />
              )}
            </form.Field>

            <form.Field name="SITE_DESCRIPTION" validators={{ onSubmit: schema.shape.SITE_DESCRIPTION }}>
              {field => (
                <TextField
                  field={field}
                  label={optionMap.SITE_DESCRIPTION?.name}
                  description={optionMap.SITE_DESCRIPTION?.description}
                  placeholder="请输入系统描述"
                  multiline
                  rows={2}
                  required={isRequired('SITE_DESCRIPTION')}
                  disabled={!isEdit}
                />
              )}
            </form.Field>
          </div>
        </div>

        <SitePreview store={form.store} />
      </form>

      <ConfigResetDialog
        open={resetDialogOpen}
        onOpenChange={setResetDialogOpen}
        onConfirm={resetToDefault}
        isResetting={isResetting}
        description="确认恢复基础配置为系统默认值吗？该操作不可撤销。"
      />
    </>
  )
}
