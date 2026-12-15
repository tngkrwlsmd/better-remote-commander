import { z } from 'zod';

/** Convert input schemas with the native Zod 4 API; defaults must not become required inputs. */
export function zodToJsonSchema(schema: z.ZodType) {
  return z.toJSONSchema(schema, { target: 'draft-07', io: 'input' });
}
