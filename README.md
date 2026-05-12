Resumo do Projeto

Este projeto nasceu da necessidade de desacoplar a gestão de segredos e certificados do ecossistema de ETL da empresa. Desenvolvi um Secret Manager proprietário para centralizar de forma independente chaves de API, credenciais de VPN e certificados de banco de dados.

Inicialmente concebido em Python, o core da aplicação foi migrado para NestJS visando maior robustez e melhor integração com serviços de nuvem. O objetivo principal é remover a dependência direta entre as ferramentas de dados e a segurança das credenciais, permitindo que qualquer serviço consuma esses segredos via API.
