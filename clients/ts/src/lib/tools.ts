import type { Module } from '../types'

/** Ready-made sets of tools for a goal. Each uses what the ones before it found. */
export const GOALS = [
  { id: 'surface', name: 'Find what is exposed', about: 'Subdomains and live web servers. Does not attack anything.', tools: ['subfinder', 'assetfinder', 'dnsx', 'httpx'] },
  { id: 'services', name: 'Map open services', about: 'Open ports, and the software behind them.', tools: ['naabu', 'nmap', 'httpx'] },
  { id: 'web', name: 'Check web applications', about: 'Crawl the site, then look for known weaknesses and hidden paths.', tools: ['httpx', 'katana', 'nuclei', 'nikto', 'ffuf'] },
  { id: 'tls', name: 'Review TLS', about: 'Certificates, protocols and ciphers.', tools: ['sslyze', 'testssl'] },
  { id: 'internal', name: 'Check an internal network', about: 'Windows shares, users and directory services.', tools: ['nmap', 'enum4linux-ng', 'smbmap', 'netexec', 'ldapsearch'] },
]

/** Adds the tools of a goal, or takes away those that no other chosen goal uses. */
export function toggleGoal(tools: string[], id: string, on: boolean): string[] {
  const goal = GOALS.find(g => g.id === id)!
  if (on) return [...new Set([...tools, ...goal.tools])]
  const kept = GOALS.filter(g => g !== goal && g.tools.every(t => tools.includes(t))).flatMap(g => g.tools)
  return tools.filter(t => !goal.tools.includes(t) || kept.includes(t))
}

/** Requests a second for a gentle scan: well below the engagement's limit, if it has one. */
export const gentleRate = (limit: number | null) => (limit ? Math.max(1, Math.min(10, Math.floor(limit / 2))) : 10)

const WORDLISTS = [
  '/opt/drift/wordlists/minimal.txt',
  ...['common.txt', 'big.txt', 'directory-list-2.3-small.txt', 'directory-list-2.3-medium.txt', 'raft-medium-directories.txt']
    .map(name => `/usr/share/seclists/Discovery/Web-Content/${name}`),
]
const CHOICES: Record<string, string[]> = {
  protocol: ['smb', 'ssh', 'ldap', 'winrm', 'mssql', 'rdp', 'wmi', 'ftp', 'vnc'],
  provider: ['aws', 'azure', 'gcp'],
  mode: ['dir', 'vhost'],
  wordlist: WORDLISTS,
}
const YES_NO = ['active_scan', 'null_session']
const ELSEWHERE = ['username', 'password', 'target', 'rate', 'rate_limit'] // not among the tool settings
const LISTS = ['communities', 'checks', 'plugins']

export type Param = { name: string; kind: 'choice' | 'yesno' | 'list' | 'text'; choices?: string[]; tools: string[] }

/** The settings that the chosen tools share or have alone. Logins come from the vault, and there is one speed for all. */
export function paramsOf(modules: Module[]): Param[] {
  const params = new Map<string, Param>()
  for (const module of modules) {
    for (const name of module.params) {
      if (ELSEWHERE.includes(name)) continue
      const known = params.get(name)
      if (known) known.tools.push(module.name)
      else params.set(name, {
        name,
        kind: CHOICES[name] ? 'choice' : YES_NO.includes(name) ? 'yesno' : LISTS.includes(name) ? 'list' : 'text',
        choices: CHOICES[name],
        tools: [module.name],
      })
    }
  }
  return [...params.values()]
}

/** Turn what was typed into what the API takes. */
export function toRunParams(params: Param[], values: Record<string, string>): Record<string, unknown> {
  const result: Record<string, unknown> = {}
  for (const { name, kind, tools } of params) {
    const value = values[name]?.trim()
    if (!value) continue
    const list = kind === 'list' || (name === 'filter_codes' && tools.includes('feroxbuster'))
    result[name] = kind === 'yesno' ? value === 'yes' : list ? value.split(/[\s,]+/) : value
  }
  return result
}
