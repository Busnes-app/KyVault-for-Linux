#include "Notices.h"

#include "Brand.h"

#include <KLocalizedString>
#include <QFile>
#include <QStandardPaths>
#include <QVariantMap>

QVariantList Notices::list() const
{
    const QString base = QStringLiteral(":/legal/LICENSES/");
    QList<std::pair<QString, QString>> all = {
        {i18n("This app: GNU General Public License 3"), QStringLiteral(":/legal/LICENSE")},
        {i18n("Overview of third-party parts"), base + QStringLiteral("README.md")},
        {QStringLiteral("QtKeychain"), base + QStringLiteral("QtKeychain-BSD-3-Clause.txt")},
        {QStringLiteral("Space Grotesk"), base + QStringLiteral("SpaceGrotesk-OFL.txt")},
        {QStringLiteral("IBM Plex Mono"), base + QStringLiteral("IBMPlexMono-OFL.txt")},
        {QStringLiteral("Lucide"), base + QStringLiteral("Lucide-ISC.md")},
        {QStringLiteral("ky-ui"), base + QStringLiteral("ky-ui-MIT.txt")},
    };
    const QString crates = QStandardPaths::locate(QStandardPaths::GenericDataLocation,
                                                  QStringLiteral("licenses/" KY_APP_ID "/third-party/rust-crates.txt"));
    if (!crates.isEmpty())
        all.append({i18n("Rust standard library and crates"), crates});
    QVariantList out;
    for (const auto& [name, path] : std::as_const(all))
        out << QVariantMap{{QStringLiteral("name"), name}, {QStringLiteral("path"), path}};
    return out;
}

QStringList Notices::lines(const QString& path) const
{
    const QVariantList known = list();
    const bool listed = std::any_of(known.begin(), known.end(), [&](const QVariant& n) { return n.toMap().value(QStringLiteral("path")) == path; });
    QFile f(path);
    if (!listed || !f.open(QIODevice::ReadOnly))
        return {};
    return QString::fromUtf8(f.readAll()).split(u'\n');
}
