#include <gmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

extern size_t mpz_out_str(FILE *, int, const mpz_t);

int main() {
    // Чтение размера числа в битах из input.txt
    FILE *input = fopen("./input-output/input.txt", "r");
    if (!input) {
        fprintf(stderr, "Cannot open input.txt\n");
        return 1;
    }
    unsigned long bits;
    if (fscanf(input, "%lu", &bits) != 1) {
        fprintf(stderr, "Error reading bits from input.txt\n");
        fclose(input);
        return 1;
    }
    fclose(input);

    // Инициализация генератора случайных чисел
    gmp_randstate_t state;
    gmp_randinit_default(state);
    gmp_randseed_ui(state, time(NULL) ^ (unsigned long)state);

    // Генерация простого числа
    mpz_t p;
    mpz_init(p);
    int is_prime = 0;
    while (!is_prime) {
        mpz_urandomb(p, state, bits);        // Случайное число заданной длины
        mpz_setbit(p, bits - 1);            // Устанавливаем старший бит
        if (mpz_even_p(p)) mpz_add_ui(p, p, 1); // Делаем число нечётным
        is_prime = mpz_probab_prime_p(p, 25); // Проверка на простоту (Miller-Rabin)
    }

    // Запись результата в output.txt
    FILE *output = fopen("./input-output/output.txt", "w");
    if (!output) {
        fprintf(stderr, "Cannot open output.txt\n");
        mpz_clear(p);
        gmp_randclear(state);
        return 1;
    }
    mpz_out_str(output, 10, p); // Вывод числа в десятичной системе
    fprintf(output, "\n");
    fclose(output);

    // Очистка
    mpz_clear(p);
    gmp_randclear(state);
    return 0;
}