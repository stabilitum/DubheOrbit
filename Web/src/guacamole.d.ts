declare module 'guacamole-common-js' {
  interface Status {
    code: number
    message?: string
  }
  interface Tunnel {
    uuid: string | null
    setUUID(id: string): void
    setState(state: number): void
    isConnected(): boolean
    connect(): void
    disconnect(): void
    sendMessage(...args: (string | number)[]): void
    oninstruction?: (opcode: string, args: string[]) => void
    onerror?: (status: Status) => void
  }
  interface Display {
    getElement(): HTMLElement
    getWidth(): number
    getHeight(): number
    scale(ratio: number): void
    onresize?: () => void
  }
  interface MouseState {
    left?: boolean
    middle?: boolean
    right?: boolean
    up?: boolean
    down?: boolean
    x: number
    y: number
  }
  interface Client {
    createFileStream(mime: string, name: string): import('./lib/terminal-transfers').OutgoingFile
    createClipboardStream(type: string): import('./lib/terminal-transfers').OutgoingFile
    onclipboard?: (stream: import('./lib/terminal-transfers').IncomingFile, mime: string) => void
    onfilesystem?: (drive: import('./lib/terminal-transfers').SharedDrive, name: string) => void
    onfile?: (stream: import('./lib/terminal-transfers').IncomingFile, mime: string, name: string) => void
    getDisplay(): Display
    connect(): void
    disconnect(): void
    sendSize(width: number, height: number): void
    sendMouseState(state: MouseState, scale: boolean): void
    sendKeyEvent(pressed: number, keysym: number): void
    onstatechange?: (state: number) => void
    onerror?: (status: Status) => void
    onrequired?: () => void
  }
  const Guacamole: {
    Parser: new () => { receive(data: string): void; oninstruction: (op: string, args: string[]) => void }
    Tunnel: new () => Tunnel
    Client: new (tunnel: Tunnel) => Client
    Keyboard: new (element: HTMLElement) => {
      reset(): void
      onkeydown?: (key: number) => boolean
      onkeyup?: (key: number) => void
    }
    Mouse: new (element: HTMLElement) => {
      reset(): void
      onEach(events: string[], cb: (event: { state: MouseState }) => void): void
    }
  }
  export default Guacamole
}
