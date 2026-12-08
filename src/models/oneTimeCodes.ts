/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import {
  CreationOptional,
  DataTypes,
  InferAttributes,
  InferCreationAttributes,
  Model,
  Sequelize,
} from 'sequelize';

export type OneTimeCodeChannel = 'email' | 'phone';

export class OneTimeCode extends Model<
  InferAttributes<OneTimeCode>,
  InferCreationAttributes<OneTimeCode>
> {
  declare id: CreationOptional<string>;
  declare userId: string;
  declare channel: OneTimeCodeChannel;
  declare attemptKey: string;
  // The address the code was sent to. A code only verifies while it is still the account's.
  declare destination: string;
  declare codeHash: string;
  declare expiresAt: Date;
  declare createdAt: CreationOptional<Date>;
  declare updatedAt: CreationOptional<Date>;
}

const initializeOneTimeCodeModel = (sequelize: Sequelize) => {
  OneTimeCode.init(
    {
      id: {
        type: DataTypes.UUID,
        primaryKey: true,
        defaultValue: DataTypes.UUIDV4,
      },
      userId: {
        type: DataTypes.UUID,
        allowNull: false,
      },
      channel: {
        type: DataTypes.STRING(16),
        allowNull: false,
      },
      attemptKey: {
        type: DataTypes.STRING(255),
        allowNull: false,
      },
      destination: {
        type: DataTypes.STRING(255),
        allowNull: false,
      },
      codeHash: {
        type: DataTypes.STRING(255),
        allowNull: false,
      },
      expiresAt: {
        type: DataTypes.DATE,
        allowNull: false,
      },
      createdAt: DataTypes.DATE,
      updatedAt: DataTypes.DATE,
    },
    {
      sequelize,
      tableName: 'one_time_codes',
      timestamps: true,
    },
  );

  return OneTimeCode;
};

export default initializeOneTimeCodeModel;
