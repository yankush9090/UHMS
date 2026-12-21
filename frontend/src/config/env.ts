import { z } from "zod";

const envSchema = z.object({
  VITE_APP_NAME: z.string().trim().min(1).default("UHMS"),
  VITE_APP_ENV: z.enum(["development", "testing", "staging", "production"]).default("development"),
  VITE_API_BASE_URL: z
    .string()
    .trim()
    .url("VITE_API_BASE_URL must be a valid URL")
    .default("http://localhost:8080")
    .transform((url) => url.replace(/\/+$/, "")),
  VITE_API_TIMEOUT_MS: z.coerce.number().int().positive().max(120_000).default(15_000),
});

export type AppEnv = z.infer<typeof envSchema>;

export function parseEnv(rawEnv: Record<string, unknown>): AppEnv {
  const result = envSchema.safeParse({
    VITE_APP_NAME: rawEnv.VITE_APP_NAME || undefined,
    VITE_APP_ENV: rawEnv.VITE_APP_ENV || undefined,
    VITE_API_BASE_URL: rawEnv.VITE_API_BASE_URL || undefined,
    VITE_API_TIMEOUT_MS: rawEnv.VITE_API_TIMEOUT_MS || undefined,
  });

  if (!result.success) {
    const issues = result.error.issues.map((issue) => `${issue.path.join(".")}: ${issue.message}`);
    throw new Error(`Invalid frontend environment configuration:\n${issues.join("\n")}`);
  }

  return result.data;
}

export const env: AppEnv = parseEnv(import.meta.env as Record<string, unknown>);
