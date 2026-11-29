import { hasLocale } from "next-intl";
import { getRequestConfig } from "next-intl/server";
import { type AppLocale, routing } from "./routing";

const MESSAGE_LOADERS: Record<AppLocale, () => Promise<{ default: Record<string, unknown> }>> = {
  en: () => import("../../messages/en.json"),
  th: () => import("../../messages/th.json"),
};

export default getRequestConfig(async ({ requestLocale }) => {
  const requested = await requestLocale;
  const locale: AppLocale = hasLocale(routing.locales, requested)
    ? requested
    : routing.defaultLocale;

  return {
    locale,
    messages: (await MESSAGE_LOADERS[locale]()).default,
  };
});
