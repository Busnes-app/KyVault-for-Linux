#pragma once
#include <QObject>
#include <QVariantList>

// The app's licence and the notices of its parts. All but one are built in. The Rust crates' own texts
// are large and come with the package; a build without them does not list them.
class Notices : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QVariantList list READ list CONSTANT) // {name, path}
public:
    using QObject::QObject;
    QVariantList list() const;
    // Reads only what `list` names.
    Q_INVOKABLE QStringList lines(const QString& path) const;
};
