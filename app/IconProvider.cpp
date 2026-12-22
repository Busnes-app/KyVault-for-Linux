#include "IconProvider.h"

#include <QFile>
#include <QPainter>
#include <QSvgRenderer>

IconProvider::IconProvider()
    : QQuickImageProvider(QQuickImageProvider::Image)
{
}

QImage IconProvider::requestImage(const QString& id, QSize* size, const QSize& requested)
{
    const QString name = id.section(QLatin1Char('/'), 0, 0);
    const QString colour = id.section(QLatin1Char('/'), 1, 1);
    const QSize s = requested.isValid() && !requested.isEmpty() ? requested : QSize(24, 24);
    QImage image(s, QImage::Format_ARGB32_Premultiplied);
    image.fill(Qt::transparent);
    QFile f(QStringLiteral(":/qml/icons/%1.svg").arg(name));
    if (f.open(QIODevice::ReadOnly)) {
        QSvgRenderer svg(f.readAll().replace("currentColor", '#' + colour.toLatin1()));
        QPainter p(&image);
        svg.render(&p);
    } else {
        qWarning("missing icon %s", qPrintable(name));
    }
    if (size)
        *size = s;
    return image;
}
