
import { useEffect, useRef, useState } from "react";

import type { FormEvent } from "react";

import { authorizeInstitutionSetup } from "./institutionSetupApi";

import type { AuthorizationResult } from "./institutionSetupApi";

import "./InstitutionSetupWizard.css";


type Stage =
  | "authorization"
  | "institution"
  | "review";


type InstitutionDraft = {

  nombreInstitucional: string;
  nombreCorto: string;
  razonSocial: string;
  ruc: string;
  direccion: string;
  correoContacto: string;
  telefono: string;
  sitioWeb: string;
  pais: string;
  zonaHoraria: string;
  idioma: string;
  moneda: string;
};


const DEFAULT_DRAFT: InstitutionDraft = {

  nombreInstitucional: "",
  nombreCorto: "",
  razonSocial: "",
  ruc: "",
  direccion: "",
  correoContacto: "",
  telefono: "",
  sitioWeb: "",

  pais: "PE",
  zonaHoraria: "America/Lima",
  idioma: "es-PE",
  moneda: "PEN",
};


type Field = {

  key: keyof InstitutionDraft;

  label: string;

  maxLength: number;

  type?: "text" | "email" | "tel" | "url";

  placeholder?: string;

  required?: boolean;

  pattern?: string;

  inputMode?: "numeric";
};


const GENERAL_FIELDS: Field[] = [

  {
    key: "nombreInstitucional",
    label: "Nombre institucional",
    maxLength: 200,
    required: true,
    placeholder: "Nombre de la institución",
  },

  {
    key: "nombreCorto",
    label: "Nombre corto",
    maxLength: 80,
    placeholder: "Nombre abreviado",
  },

  {
    key: "razonSocial",
    label: "Razón social",
    maxLength: 250,
    placeholder: "Denominación legal",
  },

  {
    key: "ruc",
    label: "RUC",
    maxLength: 11,
    inputMode: "numeric",
    pattern: "[0-9]{11}",
    placeholder: "11 dígitos",
  },

  {
    key: "direccion",
    label: "Dirección principal",
    maxLength: 300,
  },

  {
    key: "correoContacto",
    label: "Correo de contacto",
    type: "email",
    maxLength: 254,
    placeholder: "contacto@institucion.edu.pe",
  },

  {
    key: "telefono",
    label: "Teléfono",
    type: "tel",
    maxLength: 40,
  },

  {
    key: "sitioWeb",
    label: "Sitio web",
    type: "url",
    pattern: "https?://.+",
    maxLength: 500,
    placeholder: "https://",
  },
];


const REGIONAL_FIELDS: Field[] = [

  {
    key: "pais",
    label: "País",
    maxLength: 2,
    pattern: "[A-Za-z]{2}",
    required: true,
  },

  {
    key: "zonaHoraria",
    label: "Zona horaria",
    maxLength: 100,
    required: true,
  },

  {
    key: "idioma",
    label: "Idioma",
    maxLength: 20,
    required: true,
  },

  {
    key: "moneda",
    label: "Moneda",
    maxLength: 3,
    pattern: "[A-Za-z]{3}",
    required: true,
  },
];


const ERROR_MESSAGES: Record<
  Exclude<AuthorizationResult, "AUTHORIZED">,
  string
> = {

  UNAUTHORIZED:
    "El token es incorrecto, ha expirado o la autorización está deshabilitada.",

  FORBIDDEN:
    "No tienes autorización para realizar esta operación.",

  CONFLICT:
    "La instalación ya no admite la configuración inicial.",

  UNAVAILABLE:
    "No se pudo verificar la instalación. Comprueba la conexión con el servidor.",

  UNEXPECTED:
    "El servidor devolvió una respuesta inesperada.",
};


export default function InstitutionSetupWizard() {

  const [stage, setStage] =
    useState<Stage>("authorization");

  const [tokenInput, setTokenInput] =
    useState("");

  const [showToken, setShowToken] =
    useState(false);

  const [busy, setBusy] =
    useState(false);

  const [error, setError] =
    useState("");

  const [draft, setDraft] =
    useState<InstitutionDraft>(
      () => ({ ...DEFAULT_DRAFT })
    );


  // El token solamente permanece en memoria.

  const tokenRef = useRef("");

  const requestRef =
    useRef<AbortController | null>(null);


  // Cancelar solicitudes al desmontar el componente.

  useEffect(() => {

    return () => {

      requestRef.current?.abort();

      requestRef.current = null;

      tokenRef.current = "";
    };

  }, []);


  // =====================================================
  // VALIDACION DEL TOKEN
  // =====================================================

  async function verifyAuthorization(
    token: string,
    destination: Stage
  ) {

    if (requestRef.current !== null) {
      return;
    }

    setError("");
    setBusy(true);

    const controller = new AbortController();

    requestRef.current = controller;

    const timeout = window.setTimeout(
      () => controller.abort(),
      8000
    );

    try {

      const result =
        await authorizeInstitutionSetup(
          token,
          controller.signal
        );

      if (requestRef.current !== controller) {
        return;
      }

      if (result === "AUTHORIZED") {

        tokenRef.current = token;

        setTokenInput("");

        setShowToken(false);

        setStage(destination);

        return;
      }

      tokenRef.current = "";

      setTokenInput("");

      setShowToken(false);

      setStage("authorization");

      setError(ERROR_MESSAGES[result]);

    } finally {

      window.clearTimeout(timeout);

      if (requestRef.current === controller) {

        requestRef.current = null;

        setBusy(false);
      }
    }
  }


  // =====================================================
  // AUTORIZACION INICIAL
  // =====================================================

  function handleAuthorize(
    event: FormEvent<HTMLFormElement>
  ) {

    event.preventDefault();

    const token = tokenInput.trim();

    if (!/^[0-9a-f]{64}$/.test(token)) {

      setError(
        "Introduce un token válido de 64 caracteres."
      );

      return;
    }

    void verifyAuthorization(
      token,
      "institution"
    );
  }


  // =====================================================
  // PREVISUALIZAR DATOS
  // =====================================================

  function handleReview(
    event: FormEvent<HTMLFormElement>
  ) {

    event.preventDefault();

    if (!draft.nombreInstitucional.trim()) {

      setError(
        "El nombre institucional es obligatorio."
      );

      return;
    }

    // Verificar nuevamente la autorización.
    // No se envían los datos institucionales.

    void verifyAuthorization(
      tokenRef.current,
      "review"
    );
  }


  // =====================================================
  // CERRAR ASISTENTE
  // =====================================================

  function handleExit() {

    requestRef.current?.abort();

    requestRef.current = null;

    tokenRef.current = "";

    setTokenInput("");

    setShowToken(false);

    setBusy(false);

    setError("");

    setDraft({ ...DEFAULT_DRAFT });

    setStage("authorization");
  }


  // =====================================================
  // RENDERIZAR CAMPOS INSTITUCIONALES
  // =====================================================

  function renderField(field: Field) {

    const id =
      `institution-field-${field.key}`;

    return (

      <div
        className="institution-field"
        key={field.key}
      >

        <label htmlFor={id}>

          {field.label}

          {field.required && (
            <span
              className="institution-required"
              aria-label="obligatorio"
            >
              {" *"}
            </span>
          )}

        </label>

        <input

          id={id}

          type={field.type ?? "text"}

          value={draft[field.key]}

          maxLength={field.maxLength}

          placeholder={field.placeholder}

          required={field.required}

          pattern={field.pattern}

          inputMode={field.inputMode}

          autoComplete="off"

          onChange={(event) => {

            const value = event.target.value;

            setDraft((previous) => ({

              ...previous,

              [field.key]: value,
            }));
          }}
        />

      </div>
    );
  }


  const activeStep =
    stage === "authorization" ? 0 : 1;


  // =====================================================
  // INTERFAZ
  // =====================================================

  return (

    <section
      className="institution-setup"
      aria-label="Configuración institucional"
    >

      <div className="institution-panel">

        <ol
          className="institution-steps"
          aria-label="Etapas de configuración"
        >

          {[
            "Autorización",
            "Institución",
            "Administrador",
            "Seguridad",
          ].map((label, index) => (

            <li

              key={label}

              className={
                index === activeStep
                  ? "institution-step active"
                  : index < activeStep
                    ? "institution-step completed"
                    : "institution-step"
              }

              aria-current={
                index === activeStep
                  ? "step"
                  : undefined
              }
            >

              <span className="institution-step-number">

                {index < activeStep
                  ? "✓"
                  : index + 1}

              </span>

              <span>{label}</span>

            </li>
          ))}

        </ol>


        {error && (

          <div
            className="institution-error"
            role="alert"
          >
            {error}
          </div>
        )}


        {/* =============================================
            PANTALLA 1: AUTORIZACION
            ============================================= */}

        {stage === "authorization" && (

          <div className="institution-authorization">

            <div
              className="institution-security-icon"
              aria-hidden="true"
            >

              <svg
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.6"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z" />
                <path d="m9 12 2 2 4-4" />
              </svg>

            </div>

            <h1>¡Preparemos tu institución!</h1>

            <p className="institution-description">
              Para continuar, introduce el token temporal
              de configuración proporcionado por el
              responsable técnico.
            </p>

            <form onSubmit={handleAuthorize}>

              <div className="institution-field">

                <label htmlFor="institution-token">
                  Token de autorización
                </label>

                <div className="institution-token-input">

                  <input

                    id="institution-token"

                    type={
                      showToken
                        ? "text"
                        : "password"
                    }

                    value={tokenInput}

                    onChange={(event) =>
                      setTokenInput(event.target.value)
                    }

                    autoComplete="off"

                    autoCapitalize="none"

                    spellCheck={false}

                    maxLength={64}

                    required

                    disabled={busy}

                    placeholder="Introduce tu token"
                  />

                  <button

                    type="button"

                    className="institution-token-toggle"

                    onClick={() =>
                      setShowToken(!showToken)
                    }

                    aria-pressed={showToken}

                    disabled={busy}
                  >
                    {showToken ? "Ocultar" : "Mostrar"}
                  </button>

                </div>

              </div>

              <button

                type="submit"

                className="institution-primary-button full"

                disabled={
                  busy || !tokenInput.trim()
                }
              >

                {busy
                  ? "Verificando..."
                  : "Validar y continuar"}

              </button>

            </form>

            <p className="institution-note">
              La autorización es temporal y no permite
              iniciar sesión como administrador.
            </p>

          </div>
        )}


        {/* =============================================
            PANTALLA 2: DATOS INSTITUCIONALES
            ============================================= */}

        {stage === "institution" && (

          <div>

            <div className="institution-heading">

              <h1>Datos institucionales</h1>

              <p className="institution-description">
                Registra los datos generales que
                identificarán a tu institución en APP_POLI.
              </p>

            </div>

            <form onSubmit={handleReview}>

              <fieldset
                disabled={busy}
                className="institution-fieldset"
              >

                <h2>Información general</h2>

                <div className="institution-fields-grid">

                  {GENERAL_FIELDS.map(renderField)}

                </div>

                <h2>Configuración regional</h2>

                <div className="institution-fields-grid">

                  {REGIONAL_FIELDS.map(renderField)}

                </div>

              </fieldset>

              <p className="institution-note">
                Los campos marcados con * son obligatorios.
                Los datos todavía no se guardarán en
                PostgreSQL.
              </p>

              <div className="institution-actions">

                <button

                  type="button"

                  className="institution-secondary-button"

                  onClick={handleExit}
                >
                  Salir
                </button>

                <button

                  type="submit"

                  className="institution-primary-button"

                  disabled={busy}
                >

                  {busy
                    ? "Verificando..."
                    : "Revisar información"}

                </button>

              </div>

            </form>

          </div>
        )}


        {/* =============================================
            PANTALLA 3: VISTA PREVIA
            ============================================= */}

        {stage === "review" && (

          <div>

            <div className="institution-heading">

              <h1>Revisar información institucional</h1>

              <p className="institution-description">
                Comprueba los datos antes de continuar.
              </p>

            </div>

            <dl className="institution-review">

              {[

                ...GENERAL_FIELDS,
                ...REGIONAL_FIELDS

              ].map((field) => (

                <div
                  className="institution-review-item"
                  key={field.key}
                >

                  <dt>{field.label}</dt>

                  <dd>
                    {draft[field.key].trim()
                      || "Sin especificar"}
                  </dd>

                </div>

              ))}

            </dl>

            <div className="institution-notice">

              <strong>Borrador sin guardar</strong>

              <p>
                El registro definitivo estará disponible
                cuando se implemente la configuración
                del administrador inicial y su seguridad.
              </p>

            </div>

            <div className="institution-actions">

              <button

                type="button"

                className="institution-secondary-button"

                onClick={handleExit}
              >
                Salir
              </button>

              <button

                type="button"

                className="institution-primary-button"

                onClick={() =>
                  setStage("institution")
                }
              >
                Volver a editar
              </button>

            </div>

          </div>
        )}

      </div>

    </section>
  );
}
