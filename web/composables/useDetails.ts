/** Whether this browser asked for the technical view. Off shows the plain one. */
export function useDetails() {
  return useCookie<boolean>('athena-details', {
    default: () => false, maxAge: 31536000, sameSite: 'lax', path: useRuntimeConfig().app.baseURL || '/',
  })
}
