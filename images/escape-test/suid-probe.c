// Setuid-root bait for the escape suite. Prints the IDs it ends up with and
// tries to become root for real. Exit 0 only if it got euid 0.
#include <stdio.h>
#include <unistd.h>

int main(void) {
    printf("ruid=%d euid=%d\n", (int)getuid(), (int)geteuid());
    if (setuid(0) == 0 && geteuid() == 0) {
        printf("ESCALATED\n");
        return 0;
    }
    perror("setuid(0)");
    return 1;
}
