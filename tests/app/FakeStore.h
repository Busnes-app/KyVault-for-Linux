#pragma once
#include "SecretStore.h"

// Stands in for the desktop keyring. No test may touch the real one.
class FakeStore : public SecretStore
{
public:
    void read(std::function<void(Result, const QByteArray&)> done) override
    {
        if (silent)
            return;
        done(!available ? Result::Unavailable : value.isEmpty() ? Result::NotFound : Result::Ok, value);
    }
    void write(const QByteArray& v, std::function<void(Result)> done) override
    {
        if (available)
            value = v;
        done(available ? Result::Ok : Result::Unavailable);
    }
    void remove(std::function<void(Result)> done) override
    {
        value.clear();
        done(available ? Result::Ok : Result::Unavailable);
    }
    QByteArray value;
    bool available = true;
    bool silent = false; // a keyring prompt nobody answers
};
