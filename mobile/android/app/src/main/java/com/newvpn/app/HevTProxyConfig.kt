package com.newvpn.app

/** Builds the one-shot YAML consumed by hev-socks5-tunnel 2.21.0. */
internal object HevTProxyConfig {
    fun render(port: Int, username: String, password: String): String {
        require(port in 1..65535) { "SOCKS5 port must be in 1..65535" }
        require(username.isBlank() == password.isBlank()) {
            "SOCKS5 username and password must both be set or both be empty"
        }
        val auth = if (username.isNotBlank()) {
            "\n              username: '$username'\n              password: '$password'"
        } else {
            ""
        }
        return """
            misc:
              task-stack-size: 81920
            tunnel:
              mtu: 8500
            socks5:
              port: $port
              address: '127.0.0.1'
              udp: 'udp'$auth
            mapdns:
              address: 198.18.0.2
              port: 53
              network: 100.64.0.0
              netmask: 255.192.0.0
              cache-size: 10000
        """.trimIndent() + "\n"
    }

    fun redactedSummary(port: Int, username: String, password: String): String {
        val auth = username.isNotBlank() && password.isNotBlank()
        return "socks5={port:$port,address:127.0.0.1,udp:udp,username:${if (auth) "<redacted>" else "absent"},password:${if (auth) "<redacted>" else "absent"}}, mapdns=198.18.0.2:53"
    }
}
