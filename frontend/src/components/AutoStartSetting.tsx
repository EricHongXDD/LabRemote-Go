import {useEffect, useState} from 'react'
import {AutoStartEnabled, SetAutoStart} from '../../wailsjs/go/main/DesktopApp'
import {parseAppError} from '../lib/errors'

export default function AutoStartSetting() {
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')

  const readSetting = async () => {
    setBusy(true)
    setError('')
    try {
      setEnabled(await AutoStartEnabled())
    } catch (cause) {
      setError(`读取开机自启设置失败：${parseAppError(cause).message}`)
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => { void readSetting() }, [])

  const toggle = async () => {
    if (busy || enabled === null) return
    setBusy(true)
    setError('')
    try {
      await SetAutoStart(!enabled)
      setEnabled(!enabled)
    } catch (cause) {
      setError(`更新开机自启设置失败：${parseAppError(cause).message}`)
    } finally {
      setBusy(false)
    }
  }

  return <div className="autostart-setting">
    <label title="当前用户登录桌面后启动 LabRemote">
      <input type="checkbox" checked={enabled === true} disabled={busy || enabled === null} onChange={toggle} />
      开机自启
    </label>
    {error && <div role="alert">{error} {enabled === null && <button onClick={readSetting}>重试</button>}</div>}
  </div>
}
