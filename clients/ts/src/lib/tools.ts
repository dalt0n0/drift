import type { Module } from '../types'

/** Ready-made sets of tools for a goal. Each uses what the ones before it found. */
export const GOALS = [
  { id: 'surface', name: 'Find what is exposed', about: 'Subdomains and live web servers. Does not attack anything.', tools: ['subfinder', 'assetfinder', 'dnsx', 'httpx'] },
  { id: 'services', name: 'Map open services', about: 'Open ports, and the software behind them.', tools: ['naabu', 'nmap', 'httpx'] },
  { id: 'web', name: 'Check web applications', about: 'Crawl the site, then look for known weaknesses and hidden paths.', tools: ['httpx', 'katana', 'nuclei', 'nikto', 'ffuf'] },
  { id: 'tls', name: 'Review TLS', about: 'Certificates, protocols and ciphers.', tools: ['sslyze', 'testssl'] },
  { id: 'internal', name: 'Check an internal network', about: 'Windows shares, users and directory services.', tools: ['nmap', 'enum4linux-ng', 'smbmap', 'netexec', 'ldapsearch'] },
]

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
const LISTS = ['communities', 'checks', 'plugins']

export type Param = { name: string; kind: 'choice' | 'yesno' | 'list' | 'text'; choices?: string[]; tools: string[] }

/** The settings that the chosen tools share or have alone. Logins come from the vault. */
export function paramsOf(modules: Module[]): Param[] {
  const params = new Map<string, Param>()
  for (const module of modules) {
    for (const name of module.params) {
      if (name === 'username' || name === 'password' || name === 'target') continue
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
