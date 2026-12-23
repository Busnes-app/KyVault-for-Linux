#pragma once
#include "Brand.h"

#include <QString>

// Written out on purpose, not taken from packaging/app-id.json: these are permanent once an app is released.
struct AppIds
{
    QString id, domain, name;
};
inline const AppIds krotriApp{QStringLiteral("com.krotri.vault"), QStringLiteral("krotri.com"), QStringLiteral("Krotri Vault")};
inline const AppIds kyApp{QStringLiteral("com.kysecurity.vault"), QStringLiteral("kysecurity.com"), QStringLiteral("KyVault")};
inline const AppIds& thisApp = KY_BRAND_KROTRI ? krotriApp : kyApp;
inline const AppIds& otherApp = KY_BRAND_KROTRI ? kyApp : krotriApp;
