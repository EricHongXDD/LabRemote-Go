import {useCallback, useEffect, useMemo, useRef, useState} from 'react'
import {
  ImportOpenVPNConfig,
  CancelATrustLogin,
  SubmitOpenVPNOTP,
  AcceptHostKey,
  AcceptTunnelCertificate,
  AcceptConnectionTestCertificate,
  ClearSavedCredential,
	CloseBrowserAccess,
  CloseTerminal,
  CloseConnectionTestSession,
  ConnectAndOpenTerminal,
  ConnectionStatus,
  CopyText,
  DeleteProfile,
  DisconnectProfile,
	ExportConnections,
  ExportMCPAIGuide,
	ImportConnections,
  ListProfiles,
  ListRemoteDirectory,
  MCPAccessToken,
  MCPClientConfig,
  MCPStatus,
	OpenBrowserResource,
  PrepareBrowserResource,
  RegenerateMCPToken,
  SaveProfile,
	SelectConnectionImportFile,
  SelectSSHPrivateKey,
  StartUpload,
  StartDownload,
  StartMCP,
  StopMCP,
  TestSSHConnection,
  TestTunnelConnection,
} from '../wailsjs/go/main/DesktopApp'
import {EventsOn} from '../wailsjs/runtime/runtime'
import {app as generatedApp} from '../wailsjs/go/models'
import ProfileDialog from './components/ProfileDialog'
import AutoStartSetting from './components/AutoStartSetting'
import ATrustLoginDialog from './components/ATrustLoginDialog'
import type {ATrustChallenge} from './components/ATrustLoginDialog'
import OpenVPNOTPDialog from './components/OpenVPNOTPDialog'
import type {OTPChallenge} from './components/OpenVPNOTPDialog'
import BrowserDialog from './components/BrowserDialog'
import ConfirmDialog from './components/ConfirmDialog'
import type {ConfirmOptions} from './components/ConfirmDialog'
import ConnectionBundleDialog from './components/ConnectionBundleDialog'
import type {ConnectionBundleMode} from './components/ConnectionBundleDialog'
import TerminalView from './components/TerminalView'
import TransferDialog from './components/TransferDialog'
import type {TransferMode} from './components/TransferDialog'
import {parseAppError} from './lib/errors'
import {runWithTrustConfirmation as runWithTrust} from './lib/trust'
import {createProfileCopyDraft, usesIsolatedTunnel, connectionModeLabel, connectionModeBadge} from './lib/profile'
import type {ConnectionProfile, ConnectionTestResult, DownloadProgress, DownloadRequest, ImportConnectionsResult, RemoteDirectory, SaveProfileRequest, TerminalTab, TestConnectionRequest, UploadProgress, UploadRequest} from './types'

type MCPState = {enabled: boolean; address: string; port: number}
type StatusValue = {connection_mode?: string; vpn?: {state: string; route_ready: boolean; reference_num: number}; ssh_connected?: boolean; ui_sessions?: number; mcp_sessions?: number; active_transfers?: number; browser_sessions?: number}
type ConnectionMenu = {profile: ConnectionProfile; x: number; y: number}
type TransferDialogState = {profile: ConnectionProfile; mode: TransferMode}

const vpnStateLabels: Record<string, string> = {
  disconnected: '未连接',
  not_required: '无需隧道',
  preparing: '正在准备',
  dialing: '正在建立隧道',
  connected: '已连接',
  reconnecting: '正在重连',
  disconnecting: '正在断开',
  failed: '连接异常',
}

export default function App() {
  const [profiles, setProfiles] = useState<ConnectionProfile[]>([])
  const [selectedID, setSelectedID] = useState('')
  const [tabs, setTabs] = useState<TerminalTab[]>([])
  const [activeTab, setActiveTab] = useState('')
  const [dialogOpen, setDialogOpen] = useState(false)
  const [transferDialog, setTransferDialog] = useState<TransferDialogState | null>(null)
  const [editing, setEditing] = useState<ConnectionProfile | null>(null)
  const [copySourceProfileID, setCopySourceProfileID] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('准备就绪')
  const [status, setStatus] = useState<StatusValue>({})
  const [mcp, setMCP] = useState<MCPState>({enabled: false, address: '', port: 38765})
  const [mcpPort, setMCPPort] = useState(38765)
  const [mcpToken, setMCPToken] = useState('')
  const [showToken, setShowToken] = useState(false)
  const [connectionMenu, setConnectionMenu] = useState<ConnectionMenu | null>(null)
  const [browserProfile, setBrowserProfile] = useState<ConnectionProfile | null>(null)
	const [bundleDialog, setBundleDialog] = useState<{mode: ConnectionBundleMode; selectedIDs?: string[]} | null>(null)
  const [aTrustChallenges, setATrustChallenges] = useState<ATrustChallenge[]>([])
  const [otpChallenges, setOTPChallenges] = useState<OTPChallenge[]>([])
  const [confirmation, setConfirmation] = useState<ConfirmOptions | null>(null)
  const confirmationResolver = useRef<((accepted: boolean) => void) | null>(null)

  const confirmAction = useCallback((options: ConfirmOptions) => new Promise<boolean>(resolve => {
    confirmationResolver.current?.(false)
    confirmationResolver.current = resolve
    setConfirmation(options)
  }), [])

  const resolveConfirmation = useCallback((accepted: boolean) => {
    const resolve = confirmationResolver.current
    confirmationResolver.current = null
    setConfirmation(null)
    resolve?.(accepted)
  }, [])

  const selected = profiles.find(value => value.id === selectedID) || null
  const selectedUsesTunnel = selected ? usesIsolatedTunnel(selected) : true
  const selectedIsATrust = selected?.connection_mode === 'atrust_ssh'
  const vpnState = status.vpn?.state || 'disconnected'
  const vpnStateLabel = vpnStateLabels[vpnState] || vpnState
  const activeTasks = (status.active_transfers || 0) + (status.browser_sessions || 0)
  const groups = useMemo(() => {
    const result = new Map<string, ConnectionProfile[]>()
    profiles.forEach(profile => {
      const name = profile.group || '实验室'
      result.set(name, [...(result.get(name) || []), profile])
    })
    return [...result.entries()]
  }, [profiles])

  const refreshProfiles = async () => {
    try {
      const values = (await ListProfiles()) as ConnectionProfile[]
      setProfiles(values || [])
      setSelectedID(current => current || values?.[0]?.id || '')
    } catch (error) {
      setNotice(parseAppError(error).message)
    }
  }

  const refreshMCP = async () => {
    try {
      const value = (await MCPStatus()) as MCPState
      setMCP(value)
      if (value.port) setMCPPort(value.port)
      if (value.enabled) setMCPToken(await MCPAccessToken())
    } catch (error) {
      setNotice(parseAppError(error).message)
    }
  }

  useEffect(() => {
    void refreshProfiles()
    void refreshMCP()
    const cancelClosed = EventsOn('terminal:closed', (event: {session_id: string; reason: string}) => {
      setTabs(current => current.map(tab => tab.id === event.session_id ? {...tab, closed: true, reason: event.reason} : tab))
    })
    const cancelATrust = EventsOn('atrust:login', (challenge: ATrustChallenge) => setATrustChallenges(current => [...current.filter(item => item.id !== challenge.id), challenge]))
    const cancelATrustClosed = EventsOn('atrust:login-closed', (event: {id:string}) => setATrustChallenges(current => current.filter(item => item.id !== event.id)))
    const cancelOTP = EventsOn('openvpn:otp', (challenge: OTPChallenge) => setOTPChallenges(current => [...current.filter(item => item.id !== challenge.id), challenge]))
    const cancelOTPClosed = EventsOn('openvpn:otp-closed', (event: {id: string}) => setOTPChallenges(current => current.filter(item => item.id !== event.id)))
    const cancelMCP = EventsOn('mcp:status', (value: MCPState) => setMCP(value))
    return () => { cancelClosed(); cancelMCP(); cancelOTP(); cancelOTPClosed(); cancelATrust(); cancelATrustClosed() }
  }, [])

  useEffect(() => {
    if (!selectedID) {
      setStatus({})
      return
    }
    const refresh = () => void ConnectionStatus(selectedID).then(value => setStatus(value as StatusValue)).catch(() => {})
    refresh()
    const timer = window.setInterval(refresh, 3000)
    return () => window.clearInterval(timer)
  }, [selectedID])

  const save = async (request: SaveProfileRequest) => {
    try {
      const saved = await SaveProfile(generatedApp.SaveProfileRequest.createFrom(request)) as ConnectionProfile
      setDialogOpen(false)
      setEditing(null)
      setCopySourceProfileID('')
      setNotice('连接配置已保存，敏感凭据由系统安全存储保护')
      await refreshProfiles()
      setSelectedID(saved.id)
    } catch (error) {
      throw new Error(parseAppError(error).message)
    }
  }

  const openNewProfile = () => {
    setEditing(null)
    setCopySourceProfileID('')
    setDialogOpen(true)
  }

  const openEditProfile = (profile: ConnectionProfile) => {
    setEditing(profile)
    setCopySourceProfileID('')
    setDialogOpen(true)
  }

  const openProfileCopy = (profile: ConnectionProfile) => {
    setEditing(createProfileCopyDraft(profile))
    setCopySourceProfileID(profile.id)
    setDialogOpen(true)
  }

  const closeProfileDialog = () => {
    setDialogOpen(false)
    setEditing(null)
    setCopySourceProfileID('')
  }

  const testTunnel = async (request: TestConnectionRequest): Promise<ConnectionTestResult> => {
    return await TestTunnelConnection(generatedApp.TestConnectionRequest.createFrom(request)) as ConnectionTestResult
  }

  const testSSH = async (request: TestConnectionRequest): Promise<ConnectionTestResult> => {
    return await runWithTrustConfirmation(request.profile, () => TestSSHConnection(generatedApp.TestConnectionRequest.createFrom(request)) as Promise<ConnectionTestResult>, request.test_session_id)
  }

  const runWithTrustConfirmation = <T,>(profile: ConnectionProfile, operation: () => Promise<T>, testSessionID?: string): Promise<T> => {
    return runWithTrust(profile, operation, {
      confirm: confirmAction,
      acceptHostKey: AcceptHostKey,
      acceptTunnelCertificate: async (profileID, fingerprint) => {
        if (testSessionID) { await AcceptConnectionTestCertificate(testSessionID, fingerprint); return }
        await AcceptTunnelCertificate(profileID, fingerprint)
        await refreshProfiles()
      },
    })
  }

  const connect = async (profile: ConnectionProfile) => {
    if (busy) return
    setBusy(true)
    setSelectedID(profile.id)
    setNotice(`正在连接 ${profile.display_name}…`)
    try {
      const sessionID = await runWithTrustConfirmation(profile, () => ConnectAndOpenTerminal(profile.id, 120, 30))
      setTabs(current => [...current, {id: sessionID, profileId: profile.id, name: profile.display_name, closed: false}])
      setActiveTab(sessionID)
      setNotice(`${profile.display_name} 已连接`)
    } catch (error) {
      const value = parseAppError(error)
      setNotice(`${value.stage ? `[${value.stage}] ` : ''}${value.message}`)
    } finally {
      setBusy(false)
    }
  }

  const startUpload = async (request: UploadRequest): Promise<UploadProgress> => {
    const profile = profiles.find(value => value.id === request.profile_id)
    if (!profile) throw new Error('连接配置不存在')
    try {
      setNotice(`正在为 ${profile.display_name} 准备上传…`)
      const value = await runWithTrustConfirmation(profile, () => StartUpload(request)) as UploadProgress
      setNotice(`已开始向 ${profile.display_name} 上传`)
      return value
    } catch (error) {
      const value = parseAppError(error)
      setNotice(value.message)
      throw error
    }
  }

  const listRemote = async (profile: ConnectionProfile, directory: string): Promise<RemoteDirectory> => {
    try {
      return await runWithTrustConfirmation(profile, () => ListRemoteDirectory(profile.id, directory)) as RemoteDirectory
    } catch (error) {
      setNotice(parseAppError(error).message)
      throw error
    }
  }

  const startDownload = async (request: DownloadRequest): Promise<DownloadProgress> => {
    const profile = profiles.find(value => value.id === request.profile_id)
    if (!profile) throw new Error('连接配置不存在')
    try {
      setNotice(`正在为 ${profile.display_name} 准备下载…`)
      const value = await runWithTrustConfirmation(profile, () => StartDownload(request)) as DownloadProgress
      setNotice(`已开始从 ${profile.display_name} 下载`)
      return value
    } catch (error) {
      setNotice(parseAppError(error).message)
      throw error
    }
  }

  const closeTab = async (sessionID: string) => {
    try { await CloseTerminal(sessionID) } catch { /* 已关闭的会话可以直接移除标签。 */ }
    setTabs(current => current.filter(tab => tab.id !== sessionID))
    setActiveTab(current => current === sessionID ? (tabs.find(tab => tab.id !== sessionID)?.id || '') : current)
  }

  const deleteProfile = async (profile: ConnectionProfile) => {
    if (!await confirmAction({
      title: `删除连接“${profile.display_name}”`,
      message: '关联的系统安全凭据也会一并删除，此操作无法撤销。',
      confirmLabel: '删除连接',
      danger: true,
    })) return
    try {
      await DeleteProfile(profile.id, true)
      setSelectedID('')
      setNotice(`已删除连接“${profile.display_name}”及其关联凭据`)
      await refreshProfiles()
    } catch (error) {
      setNotice(parseAppError(error).message)
    }
  }

  const disconnect = async (profile: ConnectionProfile) => {
    try {
      await DisconnectProfile(profile.id, false)
        setNotice(`${profile.display_name} 的连接已断开`)
    } catch (error) {
      const value = parseAppError(error)
      if (value.code === 'VPN_BUSY' && await confirmAction({
        title: '连接仍在使用中',
        message: `${value.message}\n\n是否关闭全部会话、文件传输和网页访问并强制断开？`,
        confirmLabel: '强制断开',
        danger: true,
      })) {
        await DisconnectProfile(profile.id, true)
        setNotice(`${profile.display_name} 的全部会话与连接已断开`)
      } else setNotice(value.message)
    }
  }

  const openBrowser = async (profile: ConnectionProfile, targetURL: string, launch: boolean) => {
    try {
      setNotice(`正在通过 ${profile.display_name} 打开网页访问…`)
      const accessURL = await runWithTrustConfirmation(profile, () => launch ? OpenBrowserResource(profile.id, targetURL) : PrepareBrowserResource(profile.id, targetURL))
      setNotice(launch ? `已在默认浏览器中打开 ${targetURL}` : '访问链接已生成，可复制到本机任意浏览器打开')
      setStatus(await ConnectionStatus(profile.id) as StatusValue)
      return accessURL
    } catch (error) {
      const value = parseAppError(error)
      setNotice(value.message)
      throw new Error(value.message)
    }
  }

  const closeBrowser = async (profile: ConnectionProfile) => {
    try {
      await CloseBrowserAccess(profile.id)
      setNotice(`${profile.display_name} 的网页访问代理已关闭`)
      setStatus(await ConnectionStatus(profile.id) as StatusValue)
    } catch (error) {
      setNotice(parseAppError(error).message)
    }
  }

  const showConnectionMenu = (event: React.MouseEvent, profile: ConnectionProfile) => {
    event.preventDefault()
    setSelectedID(profile.id)
    setConnectionMenu({
      profile,
      x: Math.max(8, Math.min(event.clientX, window.innerWidth - 224)),
	  y: Math.max(8, Math.min(event.clientY, window.innerHeight - 352)),
    })
  }

  const toggleMCP = async () => {
    try {
      if (mcp.enabled) {
        await StopMCP()
        setMCPToken('')
        setNotice('MCP 已关闭；图形 SSH 会话保持运行')
      } else {
        const value = await StartMCP(mcpPort) as MCPState
        setMCP(value)
        setMCPToken(await MCPAccessToken())
        setNotice('MCP 仅监听 127.0.0.1')
      }
      await refreshMCP()
    } catch (error) {
      setNotice(parseAppError(error).message)
    }
  }

  const copyMCPConfig = async () => {
    try {
      const config = await MCPClientConfig()
      await CopyText(config)
      setNotice('MCP 客户端配置已复制；剪贴板内容不会写入日志')
    } catch (error) { setNotice(parseAppError(error).message) }
  }

  const exportMCPAIGuide = async () => {
    if (!await confirmAction({
      title: '导出 AI 终端操作手册',
      message: '导出的 Markdown 将包含当前 MCP 地址和 Bearer Token，可让本机 AI 客户端直接连接并操作已授权终端。\n\n该文件等同于访问凭据，请勿上传到公开聊天、Git 或发送给无关人员。',
      confirmLabel: '继续导出',
    })) return
    try {
      const path = await ExportMCPAIGuide()
      setNotice(path ? `AI 终端操作手册已导出：${path}` : '已取消导出 AI 终端操作手册')
    } catch (error) {
      setNotice(parseAppError(error).message)
    }
  }

	const exportConnections = async (profileIDs: string[], password: string): Promise<boolean> => {
		try {
			const path = await ExportConnections(profileIDs, password)
			if (!path) {
				setNotice('已取消导出连接包')
				return false
			}
			setNotice(`已导出 ${profileIDs.length} 个连接：${path}`)
			return true
		} catch (error) {
			throw new Error(parseAppError(error).message)
		}
	}

	const selectConnectionImportFile = async (): Promise<string> => {
		try {
			return await SelectConnectionImportFile()
		} catch (error) {
			throw new Error(parseAppError(error).message)
		}
	}

	const importConnections = async (path: string, password: string): Promise<ImportConnectionsResult> => {
		try {
			const result = await ImportConnections(path, password) as ImportConnectionsResult
			await refreshProfiles()
			const renamedNotice = result.renamed > 0 ? `，其中 ${result.renamed} 个重名连接已自动改名` : ''
			setNotice(`已安全导入 ${result.imported} 个连接${renamedNotice}`)
			return result
		} catch (error) {
			throw new Error(parseAppError(error).message)
		}
	}

  const regenerateToken = async () => {
    if (!await confirmAction({
      title: '重新生成 MCP 令牌',
      message: '重新生成后旧令牌会立即失效，所有使用旧令牌的客户端都需要更新配置。',
      confirmLabel: '重新生成',
      danger: true,
    })) return
    try {
      const token = await RegenerateMCPToken()
      setMCPToken(token)
      setNotice('MCP 令牌已重新生成')
    } catch (error) { setNotice(parseAppError(error).message) }
  }

  const clearSecret = async (profileID: string, kind: 'vpn_psk' | 'vpn_password' | 'ssh_password' | 'ssh_private_key' | 'atrust_session') => {
    if (!await confirmAction({
      title: kind === 'atrust_session' ? '清除 aTrust 登录状态' : (kind === 'ssh_private_key' ? '清除已保存的 SSH 私钥' : '清除已保存的密码'),
      message: kind === 'atrust_session' ? '将断开此配置的连接并删除本机登录票据，下次连接需要重新完成网页登录。' : '清除后，下次连接前必须重新选择或输入凭据并保存。',
      confirmLabel: '清除凭据',
      danger: true,
    })) return
    try {
      await ClearSavedCredential(profileID, kind)
      setNotice('已从系统安全凭据存储清除凭据')
    } catch (error) {
      setNotice(parseAppError(error).message)
    }
  }

  return (
    <main className="app-shell">
      <header className="topbar">
        <div className="brand"><div className="brand-mark">LR</div><div><strong>LabRemote</strong><span>安全远程工作台</span></div></div>
        <div className="workspace-context">
          <strong>{selected ? selected.display_name : '远程工作区'}</strong>
          <span>{selected ? `${selected.group || '默认分组'} · ${selected.ssh.server_address}:${selected.ssh.port}` : '管理实验室连接、终端与文件'}</span>
        </div>
        <nav className="toolbar" aria-label="工作区操作">
          <button disabled={!selected} onClick={() => selected && setBrowserProfile(selected)}><span>◎</span>网页访问</button>
          <button className="toolbar-primary" disabled={!selected} onClick={() => selected && setTransferDialog({profile: selected, mode: 'upload'})}><span>⇅</span>文件传输</button>
        </nav>
        <div className="mcp-toggle">
          <span className={`status-dot ${mcp.enabled ? 'online' : ''}`} />
          <span><strong>MCP 服务</strong><small>{mcp.enabled ? '运行中' : '已关闭'}</small></span>
          <button className={`switch ${mcp.enabled ? 'on' : ''}`} onClick={toggleMCP} aria-label="切换 MCP"><b /></button>
        </div>
      </header>

      <section className="workspace">
        <aside className="sidebar">
          <div className="connection-panel-header">
            <div className="connection-panel-title"><span>连接配置</span><em>{profiles.length}</em></div>
            <div className="profile-actions" role="toolbar" aria-label="连接配置管理">
              <button className="profile-add" onClick={openNewProfile}><span>＋</span>新建</button>
              <button disabled={!selected} onClick={() => selected && openProfileCopy(selected)}>复制</button>
              <button disabled={!selected} onClick={() => selected && openEditProfile(selected)}>编辑</button>
              <button className="profile-delete" disabled={!selected} onClick={() => selected && void deleteProfile(selected)}>删除</button>
            </div>
          </div>
          <div className="connection-tree">
            {groups.map(([group, values]) => (
              <div className="tree-group" key={group}>
                <div className="group-title"><span>⌄</span>{group}<em>{values.length}</em></div>
                {values.map(profile => (
                  <button key={profile.id} title="双击连接，右键查看更多操作" className={`profile-row ${selectedID === profile.id ? 'selected' : ''}`} onClick={() => setSelectedID(profile.id)} onDoubleClick={() => void connect(profile)} onContextMenu={event => showConnectionMenu(event, profile)}>
                    <span className={`server-icon ${selectedID === profile.id && (usesIsolatedTunnel(profile) ? vpnState === 'connected' : Boolean(status.ssh_connected)) ? 'online' : ''}`}>›_</span>
                    <span><strong>{profile.display_name}</strong><small>{profile.ssh.server_address}:{profile.ssh.port}</small></span>
                    <span className="profile-badges"><b className="connection-mode-badge" title={connectionModeLabel(profile)}>{connectionModeBadge(profile)}</b>{profile.mcp_policy.enabled_for_profile && <b className="mcp-badge" title="已允许 MCP 访问">MCP</b>}</span>
                  </button>
                ))}
              </div>
            ))}
            {profiles.length === 0 && <div className="empty-list"><span>＋</span><strong>尚未添加连接</strong><small>创建连接后即可使用终端、文件传输和网页访问。</small><button onClick={openNewProfile}>新建连接</button></div>}
          </div>

			<div className="profile-portability-actions" role="toolbar" aria-label="连接导入导出">
				<button disabled={profiles.length === 0} onClick={() => setBundleDialog({mode: 'export'})}><span>⇧</span>导出连接</button>
				<button onClick={() => setBundleDialog({mode: 'import'})}><span>⇩</span>导入连接</button>
			</div>

          <div className="connection-actions">
            <button className="sidebar-connect" disabled={!selected || busy} onClick={() => selected && void connect(selected)}><span>▶</span>{busy ? '正在连接…' : '连接'}</button>
            <button disabled={!selected} onClick={() => selected && void disconnect(selected)}><span>■</span>断开</button>
          </div>

          <div className="mcp-panel">
            <div className="panel-heading"><span>本地 MCP</span><em className={mcp.enabled ? 'enabled' : ''}>{mcp.enabled ? '运行中' : '已关闭'}</em></div>
            <label className="port-field">端口<input type="number" min={1024} max={65535} disabled={mcp.enabled} value={mcpPort} onChange={event => setMCPPort(Number(event.target.value))} /></label>
            {!mcp.enabled && <p className="mcp-note">服务仅监听 127.0.0.1，开启后仍需为连接单独授权。</p>}
            {mcp.enabled && <>
              <code>{mcp.address}</code>
              <div className="token-line"><input readOnly type={showToken ? 'text' : 'password'} value={mcpToken} aria-label="MCP 访问令牌"/><button onClick={() => setShowToken(value => !value)}>{showToken ? '隐藏' : '显示'}</button></div>
              <button className="wide-action" onClick={copyMCPConfig}>复制 MCP 配置</button>
              <button className="wide-action guide" title="导出包含当前 MCP 令牌、工具说明和 AI 操作规范的 Markdown" onClick={exportMCPAIGuide}>导出 AI 终端操作手册</button>
              <button className="wide-action ghost" onClick={regenerateToken}>重新生成令牌</button>
            </>}
          </div>
          <AutoStartSetting />
        </aside>

        <section className="terminal-area">
          <div className={`tabs ${tabs.length === 0 ? 'empty' : ''}`}>
            {tabs.length === 0 && <span className="tabbar-label">终端会话</span>}
            {tabs.map(tab => (
              <button key={tab.id} className={`tab ${activeTab === tab.id ? 'active' : ''}`} onClick={() => setActiveTab(tab.id)}>
                <span className={`tab-state ${tab.closed ? 'closed' : ''}`} />{tab.name}
                <i onClick={event => { event.stopPropagation(); void closeTab(tab.id) }}>×</i>
              </button>
            ))}
            {selected && <button className="new-tab" title="打开新的终端会话" onClick={() => connect(selected)}><span>＋</span>新建终端</button>}
          </div>
          <div className="terminal-stack">
            {tabs.map(tab => <TerminalView key={tab.id} tab={tab} active={activeTab === tab.id} onReconnect={profileID => { const profile = profiles.find(value => value.id === profileID); if (profile) void connect(profile) }} />)}
            {tabs.length === 0 && <div className="terminal-empty">
              <div className="terminal-empty-card">
                <span className="empty-eyebrow">SECURE REMOTE ACCESS</span>
                <div className="prompt-glyph">&gt;_</div>
                <h1>{selected ? `连接到 ${selected.display_name}` : '开始使用 LabRemote'}</h1>
                <p>{selected ? (selectedIsATrust ? '在独立网页窗口完成 aTrust 认证，仅为此 SSH 目标建立进程内 TCP 通道。网页资源与文件传输均通过该 SSH 连接访问。' : selected.connection_mode === 'openvpn_ssh' ? '建立进程内 OpenVPN 隔离隧道，按提示输入验证码，再通过 SSH 打开终端。不创建系统网卡或路由。' : selectedUsesTunnel ? '建立进程内隔离隧道，并通过已验证的 SSH 主机打开终端。不会创建系统 VPN、网卡或路由。' : '直接连接已验证的 SSH 主机。网页访问将继续通过 SSH 转发到远端主机可访问的端口。') : '请先在左侧新建连接。配置和凭据将分别安全保存。'}</p>
                <div className="empty-actions">
                  {selected ? <>
                    <button className="button primary" onClick={() => connect(selected)}>连接并打开终端</button>
                    <button className="button secondary" onClick={() => setBrowserProfile(selected)}>网页访问</button>
                  </> : <button className="button primary" onClick={openNewProfile}>新建第一个连接</button>}
                </div>
              </div>
              <div className="security-strip">
                <span><b>01</b><strong>凭据隔离</strong><small>系统安全凭据存储</small></span>
                <span><b>02</b><strong>身份验证</strong><small>证书与 SSH 指纹固定</small></span>
                <span><b>03</b><strong>默认最小权限</strong><small>MCP 默认关闭并逐连接授权</small></span>
              </div>
            </div>}
          </div>
        </section>
      </section>

      <footer className="statusbar">
        <span title={selectedIsATrust ? 'aTrust 进程内目标 TCP 通道状态' : selected?.connection_mode === 'openvpn_ssh' ? 'OpenVPN 进程内隔离隧道状态' : selectedUsesTunnel ? '用户态隔离隧道状态' : '该配置直接连接 SSH，不建立隔离隧道'}><b className={`mini-dot ${selectedUsesTunnel ? (vpnState === 'connected' ? 'online' : '') : (status.ssh_connected ? 'online' : '')}`} />{selectedIsATrust ? `aTrust ${vpnStateLabel}` : selectedUsesTunnel ? `隧道 ${vpnStateLabel}` : '方式 仅 SSH'}</span>
        <span title="SSH 控制连接状态"><b className={`mini-dot ${status.ssh_connected ? 'online' : ''}`} />SSH {status.ssh_connected ? '已连接' : '未连接'}</span>
        <span>会话 {(status.ui_sessions || 0) + (status.mcp_sessions || 0)}</span>
        <span>活动任务 {activeTasks}</span>
        <span className="status-message" aria-live="polite"><b>i</b>{notice}</span>
        <span className={`mcp-status ${mcp.enabled ? 'enabled' : ''}`}>MCP {mcp.enabled ? `127.0.0.1:${mcp.port}` : '已关闭'}</span>
      </footer>

      {aTrustChallenges[0] && <ATrustLoginDialog key={aTrustChallenges[0].id} challenge={aTrustChallenges[0]} onCancel={CancelATrustLogin} />}
      {dialogOpen && <ProfileDialog value={editing} copySourceProfileID={copySourceProfileID} onCancel={closeProfileDialog} onSave={save} onTestTunnel={testTunnel} onTestSSH={testSSH} onCloseTestSession={CloseConnectionTestSession} onImportOpenVPNConfig={ImportOpenVPNConfig} onSelectSSHPrivateKey={SelectSSHPrivateKey} onClearSecret={clearSecret} />}
		{bundleDialog && <ConnectionBundleDialog
			profiles={profiles}
			initialMode={bundleDialog.mode}
			initialSelectedIDs={bundleDialog.selectedIDs}
			onClose={() => setBundleDialog(null)}
			onExport={exportConnections}
			onSelectImportFile={selectConnectionImportFile}
			onImport={importConnections}
		/>}
      {browserProfile && <BrowserDialog profile={browserProfile} onClose={() => setBrowserProfile(null)} onOpen={(targetURL, launch) => openBrowser(browserProfile, targetURL, launch)} onCopy={CopyText} />}
      {transferDialog && <TransferDialog
        profile={transferDialog.profile}
        initialMode={transferDialog.mode}
        terminalSessionID={tabs.find(tab => tab.id === activeTab && tab.profileId === transferDialog.profile.id && !tab.closed)?.id}
        onClose={() => setTransferDialog(null)}
        onStartUpload={startUpload}
        onStartDownload={startDownload}
        onListRemote={directory => listRemote(transferDialog.profile, directory)}
        onNotice={setNotice}
        onConfirm={confirmAction}
      />}
      {connectionMenu && <div className="connection-menu-layer" onMouseDown={() => setConnectionMenu(null)} onContextMenu={event => { event.preventDefault(); setConnectionMenu(null) }}>
        <nav className="connection-menu" style={{left: connectionMenu.x, top: connectionMenu.y}} onMouseDown={event => event.stopPropagation()}>
          <div className="connection-menu-title"><strong>{connectionMenu.profile.display_name}</strong><small>{connectionMenu.profile.ssh.server_address}:{connectionMenu.profile.ssh.port}</small></div>
          <button disabled={busy} onClick={() => { const profile = connectionMenu.profile; setConnectionMenu(null); void connect(profile) }}>▶ 连接并打开终端</button>
          <button onClick={() => { const profile = connectionMenu.profile; setConnectionMenu(null); void disconnect(profile) }}>■ 断开连接</button>
          <i />
          <button onClick={() => { setBrowserProfile(connectionMenu.profile); setConnectionMenu(null) }}>◎ 网页访问…</button>
          <button onClick={() => { const profile = connectionMenu.profile; setConnectionMenu(null); void closeBrowser(profile) }}>× 关闭网页访问</button>
          <button onClick={() => { setTransferDialog({profile: connectionMenu.profile, mode: 'upload'}); setConnectionMenu(null) }}>⇅ 文件传输</button>
          <i />
          <button onClick={() => { openProfileCopy(connectionMenu.profile); setConnectionMenu(null) }}>复制连接</button>
			<button onClick={() => { setBundleDialog({mode: 'export', selectedIDs: [connectionMenu.profile.id]}); setConnectionMenu(null) }}>导出此连接…</button>
          <button onClick={() => { openEditProfile(connectionMenu.profile); setConnectionMenu(null) }}>编辑连接</button>
          <button className="danger" onClick={() => { const profile = connectionMenu.profile; setConnectionMenu(null); void deleteProfile(profile) }}>删除连接</button>
        </nav>
      </div>}
      {otpChallenges[0] && <OpenVPNOTPDialog key={otpChallenges[0].id} challenge={otpChallenges[0]} onSubmit={SubmitOpenVPNOTP} />}
      {confirmation && <ConfirmDialog options={confirmation} onResolve={resolveConfirmation} />}
    </main>
  )
}
