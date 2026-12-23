let invitation = ''
export function captureInvitation(value: string) {
  invitation = /^[A-Za-z0-9_-]{1,256}$/.test(value) ? value : ''
}
export function takeInvitation() {
  const value = invitation
  invitation = ''
  return value
}
