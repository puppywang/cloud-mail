export const SUDO_ADMIN_TOKEN_KEY = 'sudo_admin_token'

export function hasSudoAdminToken() {
    return Boolean(localStorage.getItem(SUDO_ADMIN_TOKEN_KEY))
}

export function clearSudoAdminToken() {
    localStorage.removeItem(SUDO_ADMIN_TOKEN_KEY)
}

export function enterSudo(sudoToken) {
    if (!localStorage.getItem(SUDO_ADMIN_TOKEN_KEY)) {
        const currentToken = localStorage.getItem('token')
        if (currentToken) {
            localStorage.setItem(SUDO_ADMIN_TOKEN_KEY, currentToken)
        }
    }
    localStorage.setItem('token', sudoToken)
    window.location.href = '/inbox'
}

export function exitSudo() {
    const adminToken = localStorage.getItem(SUDO_ADMIN_TOKEN_KEY)
    localStorage.removeItem(SUDO_ADMIN_TOKEN_KEY)
    if (adminToken) {
        localStorage.setItem('token', adminToken)
        window.location.href = '/all-users'
    } else {
        localStorage.removeItem('token')
        window.location.href = '/login'
    }
}
