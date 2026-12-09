
export type AuthorizationResult =
  | "AUTHORIZED"
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "CONFLICT"
  | "UNAVAILABLE"
  | "UNEXPECTED";

const BASE_URL = "/api/core/institution-setup";

export async function authorizeInstitutionSetup(
  token: string,
  signal: AbortSignal
): Promise<AuthorizationResult> {

  if (!/^[0-9a-f]{64}$/.test(token)) {
    return "UNAUTHORIZED";
  }

  try {

    const response = await fetch(
      `${BASE_URL}/authorize`,
      {
        method: "POST",

        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
        },

        credentials: "omit",

        cache: "no-store",

        redirect: "error",

        referrerPolicy: "no-referrer",

        signal,
      }
    );

    switch (response.status) {

      case 401:
        return "UNAUTHORIZED";

      case 403:
        return "FORBIDDEN";

      case 409:
        return "CONFLICT";

      case 503:
        return "UNAVAILABLE";

      case 200: {

        const data: unknown = await response.json();

        if (
          typeof data === "object" &&
          data !== null &&
          "authorized" in data &&
          "code" in data &&
          data.authorized === true &&
          data.code === "AUTORIZACION_VALIDA"
        ) {
          return "AUTHORIZED";
        }

        return "UNEXPECTED";
      }

      default:
        return "UNEXPECTED";
    }

  } catch {

    return "UNAVAILABLE";
  }
}
