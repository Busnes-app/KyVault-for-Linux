#pragma once
#include <QQuickImageProvider>

// image://icon/<name>/<rrggbb>: a bundled outline icon in the given colour.
class IconProvider : public QQuickImageProvider
{
public:
    IconProvider();
    QImage requestImage(const QString& id, QSize* size, const QSize& requested) override;
};
