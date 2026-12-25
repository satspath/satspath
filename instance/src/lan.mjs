import { createSocket } from 'node:dgram'
import { networkInterfaces } from 'node:os'

/** The address this computer would use to reach the internet. Choosing the route sends nothing. */
const routed = () =>
  new Promise((resolve) => {
    const socket = createSocket('udp4')
    const done = (address) => {
      socket.close()
      resolve(address)
    }
    socket.once('error', () => done(null))
    socket.connect(53, '1.1.1.1', () => done(socket.address().address))
  })

// Home and shop networks first. 172.16/12 goes last because Docker and WSL use it for themselves.
const PRIVATE = [/^192\.168\./, /^10\./, /^172\.(1[6-9]|2\d|3[01])\./]

/** This computer's address on its network, also without internet. Null when it has none. */
export async function lanAddress({ route = routed, interfaces = networkInterfaces } = {}) {
  const address = await route()
  if (address) return address
  const own = Object.values(interfaces())
    .flat()
    .filter((entry) => entry.family === 'IPv4' && !entry.internal)
  for (const range of PRIVATE) {
    const found = own.find((entry) => range.test(entry.address))
    if (found) return found.address
  }
  return null
}
