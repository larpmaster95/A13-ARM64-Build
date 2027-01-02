#include <assert.h>
#include <pthread.h>
#include "../compat/legacy.c"
static volatile int32_t count;
static void *worker(void *unused) {
    (void)unused;
    for (int i = 0; i < 100000; ++i) android_atomic_inc(&count);
    return 0;
}
int main(void) {
    assert(android_atomic_inc(&count) == 0);
    assert(android_atomic_dec(&count) == 1);
    assert(android_atomic_acquire_load(&count) == 0);
    pthread_t threads[4];
    for(int i=0;i<4;i++) assert(!pthread_create(&threads[i],0,worker,0));
    for(int i=0;i<4;i++) assert(!pthread_join(threads[i],0));
    assert(android_atomic_acquire_load(&count) == 400000);
    assert(__isnanf(__builtin_nanf("")));
    assert(!__isnanf(__builtin_inff()));
    assert(!__isnanf(-0.0f));
    assert(!__isnanf(123.5f));
}
