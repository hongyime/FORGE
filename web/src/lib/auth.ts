export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  async clearToken(): Promise<void> {
    await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin", keepalive: true });
  },

  // The server owns the HttpOnly session cookie; the UI needs only display data.
  getCurrentUser(): CurrentUser | null {
    return { id: "1", name: "FORGE", username: "FORGE", email: "", avatar: "", role: "operator" };
  },
};
