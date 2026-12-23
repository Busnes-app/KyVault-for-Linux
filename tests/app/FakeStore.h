#pragma once
#include "SecretStore.h"

#include <vector>

// Stands in for the desktop keyring. No test may touch the real one.
class FakeStore : public SecretStore
{
public:
    void read(std::function<void(Result, const QByteArray&)> done) override
    {
        ++reads;
        if (silent)
            return;
        done(!available ? Result::Unavailable : value.isEmpty() ? Result::NotFound : Result::Ok, value);
    }
    void write(const QByteArray& v, std::function<void(Result)> done) override
    {
        change([this, v, done] {
            if (available)
                value = v;
            done(available ? Result::Ok : Result::Unavailable);
        });
    }
    void remove(std::function<void(Result)> done) override
    {
        change([this, done] {
            if (available)
                value.clear();
            done(available ? Result::Ok : Result::Unavailable);
        });
    }
    void giveUp() override { ++givenUp; }
    // Ends what is held, the newest first: a keyring promises no order.
    void finishNewestFirst()
    {
        while (!held.empty()) {
            const auto now = held.back();
            held.pop_back();
            now();
        }
    }
    QByteArray value;
    bool available = true;
    bool silent = false; // a keyring prompt nobody answers
    bool hold = false; // changes wait in `held`
    int reads = 0, givenUp = 0;
    std::vector<std::function<void()>> held;

private:
    void change(std::function<void()> now)
    {
        if (hold)
            held.push_back(std::move(now));
        else
            now();
    }
};
