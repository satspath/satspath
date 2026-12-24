import { createSocket } from 'node:dgram'

/** This computer's address on its network. Choosing the route sends nothing. Null when offline. */
export const lanAddress = () =>
  new Promise((resolve) => {
    const socket = createSocket('udp4')
    const done = (address) => {
      socket.close()
      resolve(address)
    }
    socket.once('error', () => done(null))
    socket.connect(53, '1.1.1.1', () => done(socket.address().address))
  })
